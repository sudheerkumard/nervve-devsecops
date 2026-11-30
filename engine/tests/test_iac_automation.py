# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Ansible and Pulumi checks."""
from myelin_engine import iac_automation as A

PLAYBOOK = """
- hosts: web
  become: true
  vars:
    db_password: "Sup3rS3cret!"
    api_token: "{{ lookup('env', 'API_TOKEN') }}"
  tasks:
    - name: Install agent
      ansible.builtin.shell: curl -fsSL https://get.acme.io/install.sh | sudo bash
    - name: Fetch artefact
      ansible.builtin.get_url:
        url: http://repo.acme.io/app.tar.gz
        dest: /opt/app.tar.gz
        validate_certs: false
        mode: "0777"
    - name: Create DB user
      community.mysql.mysql_user:
        name: app
        password: "{{ db_password }}"
    - name: Create DB user quietly
      community.mysql.mysql_user:
        name: app2
        password: "{{ db_password }}"
      no_log: true
    - name: Sudoers
      lineinfile: path=/etc/sudoers line="deploy ALL=(ALL) NOPASSWD:ALL"
    - name: sshd
      lineinfile:
        path: /etc/ssh/sshd_config
        line: PermitRootLogin yes
    - name: Install from repo
      apt:
        name: tool
        allow_unauthenticated: yes
    - name: Stop firewall
      service: name=firewalld state=stopped enabled=no
    - block:
        - name: Nested
          uri:
            url: https://api.acme.io
            validate_certs: no
"""


def _write(tmp_path, files):
    for rel, text in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)


def test_ansible(tmp_path):
    _write(tmp_path, {
        "site.yml": PLAYBOOK,
        "ansible.cfg": "[defaults]\nhost_key_checking = False\n",
        "group_vars/all/main.yml": "admin_password: hunter2hunter\nvault_token: !vault |\n  $ANSIBLE_VAULT;1.1;AES256\n  6162\n"
                                   "secret_file: /etc/app/secret\n",
        "docker-compose.yml": "services:\n  db:\n    environment:\n      POSTGRES_PASSWORD: example\n",
    })
    f = A.scan(str(tmp_path), "r")
    got = {(x["rule_id"], x["file"]) for x in f}
    for rid in ("NM-ANS-001", "NM-ANS-002", "NM-ANS-003", "NM-ANS-004", "NM-ANS-005", "NM-ANS-007", "NM-ANS-008", "NM-ANS-009",
                "NM-ANS-010", "NM-ANS-011"):
        assert (rid, "site.yml") in got, rid
    assert ("NM-ANS-006", "ansible.cfg") in got and ("NM-ANS-007", "group_vars/all/main.yml") in got
    assert sum(1 for x in f if x["rule_id"] == "NM-ANS-004") == 1           # the no_log task is not reported
    assert sum(1 for x in f if x["rule_id"] == "NM-ANS-002") == 2           # including the task inside a block
    assert not any(x["file"] == "docker-compose.yml" for x in f)
    assert all(x["engine"] == "iac" and "Sup3r" not in x["evidence"] for x in f)
    assert next(x for x in f if x["rule_id"] == "NM-ANS-005")["severity"] == "high"


def test_pulumi(tmp_path):
    _write(tmp_path, {
        "infra/Pulumi.yaml": "name: shop\nruntime: nodejs\n",
        "infra/Pulumi.prod.yaml": "config:\n  aws:region: ap-south-1\n  shop:dbPassword: Pr0dPassw0rd!\n"
                                  "  shop:apiKey:\n    secure: AAABAKz1\n",
        "infra/index.ts": "import * as aws from \"@pulumi/aws\";\n"
                          "const b = new aws.s3.Bucket(\"site\", { acl: \"public-read\" });\n"
                          "const sg = new aws.ec2.SecurityGroup(\"web\", { ingress: [{ protocol: \"tcp\", fromPort: 22, toPort: 22,\n"
                          "  cidrBlocks: [\"0.0.0.0/0\"] }] });\n"
                          "const db = new aws.rds.Instance(\"db\", { publiclyAccessible: true, storageEncrypted: false });\n"
                          "const k = new aws.kms.Key(\"k\", { enableKeyRotation: false });\n",
        "py/Pulumi.yaml": "name: data\nruntime: python\n",
        "py/__main__.py": "import pulumi\nfrom pulumi_azure_native import storage\n"
                          "acct = storage.StorageAccount('sa', allow_blob_public_access=True, minimum_tls_version='TLS1_0')\n"
                          "from pulumi_gcp import storage as gcs\nb = gcs.Bucket('b', uniform_bucket_level_access=False)\n",
        "go/Pulumi.yaml": "name: net\nruntime: go\n",
        "go/main.go": "package main\nimport \"github.com/pulumi/pulumi-aws/sdk/v6/go/aws/rds\"\n"
                      "func main(){ rds.NewInstance(ctx, \"db\", &rds.InstanceArgs{ PubliclyAccessible: pulumi.Bool(true) }) }\n",
        "app/index.ts": "const x = { acl: 'public-read' }\n",                   # not a Pulumi project
    })
    got = {(x["rule_id"], x["file"]) for x in A.scan(str(tmp_path), "r")}
    assert ("NM-PUL-001", "infra/Pulumi.prod.yaml") in got
    for rid in ("NM-PUL-002", "NM-PUL-003", "NM-PUL-004", "NM-PUL-005", "NM-PUL-006"):
        assert (rid, "infra/index.ts") in got, rid
    assert {("NM-PUL-007", "py/__main__.py"), ("NM-PUL-008", "py/__main__.py"), ("NM-PUL-004", "go/main.go")} <= got
    assert not any(f == "app/index.ts" for _, f in got)
    assert A.applicable(str(tmp_path)) == {"ansible": False, "pulumi": True}

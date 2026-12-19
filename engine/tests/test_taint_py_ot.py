# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
import pytest

from myelin_engine import taint_py

CASES = [
    ("from pymodbus.client import ModbusTcpClient\nc=ModbusTcpClient('h')\ndef on_message(client,userdata,msg):\n    c.write_register(1,msg.payload)\n", True),
    ("def on_message(client,userdata,msg):\n    v=int(msg.payload)\n    plc.write_register(1,v)\n", False),
    ("import socket\ns=socket.socket()\ndef f():\n    d=s.recv(100)\n    plc.write_register(1,d)\n", True),
    ("def f():\n    d=int(s.recv(100))\n    plc.write_register(1,d)\n", False),
    ("def f():\n    x=client.read_holding_registers(0,1)\n    modbus.write_registers(0,x.registers)\n", True),
    ("def f():\n    open('x','w').write('hello')\n    log.write('a')\n", False),
    ("def f(cfg):\n    v = cfg['setpoint']\n    plc.write_register(1, v)\n", False),
]


@pytest.mark.parametrize("src,flagged", CASES)
def test_python_ot_flows(tmp_path, src, flagged):
    (tmp_path / "a.py").write_text(src)
    got = {f["rule_id"].split(".")[-1] for f in taint_py.analyse(str(tmp_path))}
    assert ("otw" in got) == flagged

import ctypes
import logging
import os

import requests
from django.shortcuts import get_object_or_404
from django.views.decorators.clickjacking import xframe_options_exempt
from werkzeug.utils import secure_filename

logger = logging.getLogger(__name__)


def upload(request, UPLOAD):
    f = request.files["doc"]
    # ruleid: nervve.python.unrestricted-file-upload
    f.save(os.path.join(UPLOAD, request.files["doc"].filename))
    # ruleid: nervve.python.unrestricted-file-upload
    f.save(f"/data/{f.filename}")


def upload_ok(request, UPLOAD):
    f = request.files["doc"]
    name = secure_filename(f.filename)
    # ok: nervve.python.unrestricted-file-upload
    f.save(os.path.join(UPLOAD, name))


def calls(url):
    # ruleid: nervve.python.http-request-without-timeout
    requests.get(url)
    # ruleid: nervve.python.http-request-without-timeout
    requests.post(url, json={"a": 1})
    # ok: nervve.python.http-request-without-timeout
    requests.get(url, timeout=(3, 10))
    # ok: nervve.python.http-request-without-timeout
    requests.post(url, json={}, timeout=5)


def log_it(user, password, token_count):
    # ruleid: nervve.python.secret-written-to-log
    logger.info("login", password)
    # ruleid: nervve.python.secret-written-to-log
    logger.debug(f"token {password}")
    # ok: nervve.python.secret-written-to-log
    logger.info("login", user)
    # ok: nervve.python.secret-written-to-log
    logger.info("count %s", token_count)


def view(request, Invoice):
    # ruleid: nervve.python.object-reference-from-request
    a = Invoice.objects.get(pk=request.GET["id"])
    # ruleid: nervve.python.object-reference-from-request
    b = get_object_or_404(Invoice, pk=request.GET.get("id"))
    # ok: nervve.python.object-reference-from-request
    c = Invoice.objects.get(pk=request.GET["id"], owner=request.user) if False else None
    return a, b, c


def libs(path):
    # ruleid: nervve.python.native-library-by-bare-name
    ctypes.CDLL("libhelper.so")
    # ruleid: nervve.python.native-library-by-bare-name
    ctypes.WinDLL("helper.dll")
    # ok: nervve.python.native-library-by-bare-name
    ctypes.CDLL("/opt/app/lib/libhelper.so")
    # ok: nervve.python.native-library-by-bare-name
    ctypes.CDLL(path)


def shell(host, port):
    # ruleid: nervve.python.os-system-built-string
    os.system(f"ping {host}")
    # ruleid: nervve.python.os-system-built-string
    os.system("ping " + host)
    # ruleid: nervve.python.os-system-built-string
    os.system("ping {}".format(host))
    # ok: nervve.python.os-system-built-string
    os.system("uptime")


# ruleid: nervve.python.clickjacking-protection-removed
@xframe_options_exempt
def embeddable(request):
    return None


# ruleid: nervve.python.clickjacking-protection-removed
X_FRAME_OPTIONS = "ALLOWALL"
# ok: nervve.python.clickjacking-protection-removed
X_FRAME_OPTIONS = "DENY"


def body(request):
    # ruleid: nervve.python.unbounded-body-read
    data = request.get_data()
    # ok: nervve.python.unbounded-body-read
    data2 = request.get_data(parse_form_data=False)[:1000] if False else None
    return data, data2

# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Small SMTP sender for local-account emails (password reset, email verification).

Uses only the standard library. If MYELIN_SMTP_HOST is empty the message is not sent and the request
still succeeds with the same generic answer, so account existence is never revealed.
"""
import logging
import smtplib
from email.message import EmailMessage

log = logging.getLogger("myelin.auth.mail")


def configured(settings) -> bool:
    return bool((getattr(settings, "smtp_host", "") or "").strip())


def send_text(settings, to: str, subject: str, body: str, password: str = "") -> bool:
    host = (getattr(settings, "smtp_host", "") or "").strip()
    if not host:
        log.warning("email not sent: MYELIN_SMTP_HOST is not configured (subject=%s)", subject)
        return False
    port = int(getattr(settings, "smtp_port", 587) or 587)
    sender = (getattr(settings, "smtp_from", "") or "").strip() or f"RAT Flea DevSec <no-reply@{host}>"
    msg = EmailMessage()
    msg["From"], msg["To"], msg["Subject"] = sender, to, subject
    msg.set_content(body)
    try:
        if port == 465:
            with smtplib.SMTP_SSL(host, port, timeout=10) as smtp:
                if getattr(settings, "smtp_user", ""):
                    smtp.login(settings.smtp_user, password)
                smtp.send_message(msg)
        else:
            with smtplib.SMTP(host, port, timeout=10) as smtp:
                smtp.ehlo()
                if getattr(settings, "smtp_starttls", True):
                    smtp.starttls()
                    smtp.ehlo()
                if getattr(settings, "smtp_user", ""):
                    smtp.login(settings.smtp_user, password)
                smtp.send_message(msg)
        return True
    except Exception as e:                       # never fail the request or leak the error to the caller
        log.warning("email send failed: %s", type(e).__name__)
        return False

#!/usr/bin/env python3
"""Verify that a running smtp4dev instance scores a received message with Rspamd.

Waits for the smtp4dev HTTP API, sends a test email over SMTP, and polls the
message list until a non-null SpamScore (and threshold/status/rules) appears.
"""
import argparse
import json
import smtplib
import sys
import time
import urllib.request
from email.message import EmailMessage


def get_json(url, timeout=10):
    with urllib.request.urlopen(url, timeout=timeout) as response:
        return json.loads(response.read().decode("utf-8"))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--smtp-host", default="127.0.0.1")
    parser.add_argument("--smtp-port", type=int, default=2525)
    parser.add_argument("--api-base", default="http://127.0.0.1:5080")
    parser.add_argument("--timeout", type=int, default=90)
    parser.add_argument("--subject", default=None)
    args = parser.parse_args()

    api_base = args.api_base.rstrip("/")
    deadline = time.time() + args.timeout

    last_error = None
    while time.time() < deadline:
        try:
            server = get_json(api_base + "/api/server")
            print("smtp4dev API ready: rspamdEnabled=%s rspamdAutoStart=%s" % (
                server.get("rspamdEnabled"), server.get("rspamdAutoStart")), flush=True)
            break
        except Exception as ex:  # noqa: BLE001 - retry until deadline
            last_error = ex
            time.sleep(1)
    else:
        print("Timed out waiting for smtp4dev API at %s: %s" % (api_base, last_error), file=sys.stderr)
        return 1

    subject = args.subject or ("Rspamd scoring verification %d" % int(time.time() * 1000))
    message = EmailMessage()
    message["Subject"] = subject
    message["From"] = "rspamd-verify@example.com"
    message["To"] = "rspamd-verify@example.com"
    message["Message-ID"] = "<%s@example.com>" % int(time.time() * 1000)
    message.set_content(
        "Buy cheap pills now! Viagra online pharmacy discount. http://spam.example.com\n")

    sent = False
    while time.time() < deadline:
        try:
            if not sent:
                with smtplib.SMTP(args.smtp_host, args.smtp_port, timeout=15) as smtp:
                    smtp.send_message(message)
                sent = True
                print("sent test message with subject: %s" % subject, flush=True)

            result = get_json(
                api_base + "/api/messages?mailboxName=Default&folderName=INBOX&pageSize=20")
            for item in result.get("results", []):
                if item.get("subject") != subject:
                    continue
                if item.get("spamScore") is None:
                    print("message stored but not yet scored (spamScore is null)", flush=True)
                    break
                summary = {
                    "subject": item.get("subject"),
                    "spamScore": item.get("spamScore"),
                    "spamThreshold": item.get("spamThreshold"),
                    "isSpam": item.get("isSpam"),
                    "spamRules": item.get("spamRules"),
                }
                print("SCORING_VERIFIED " + json.dumps(summary), flush=True)
                return 0
        except Exception as ex:  # noqa: BLE001 - retry until deadline
            last_error = ex
        time.sleep(1)

    print("Timed out waiting for a scored message: %s" % last_error, file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())

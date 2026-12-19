"""Bounded alert delivery. Never log provider errors containing tokens."""
import json
import logging
import os
import re
import smtplib
import sqlite3
import ssl
from .outbox import Outbox
import subprocess
import threading
import time
import urllib.parse
import urllib.request
from email.message import EmailMessage

log = logging.getLogger(__name__)


def send_mail(mail):
    host = os.getenv('NOTICE_SMTP_HOST')
    if not host:
        subprocess.run(['/usr/sbin/sendmail', '-i', '-t'], input=mail.as_bytes(), check=True, timeout=30)
        return
    port = int(os.getenv('NOTICE_SMTP_PORT') or 465)
    user = os.getenv('NOTICE_SMTP_USER', '')
    mail['From'] = os.getenv('NOTICE_FROM') or user
    context = ssl.create_default_context()
    if port == 465:
        server = smtplib.SMTP_SSL(host, port, timeout=30, context=context)
    else:
        server = smtplib.SMTP(host, port, timeout=30)
    with server:
        if port != 465:
            server.starttls(context=context)
        if user:
            server.login(user, os.getenv('NOTICE_SMTP_PASSWORD', ''))
        server.send_message(mail)


def _email(subject, message):
    mail = EmailMessage()
    mail['To'] = os.environ['NOTICE_EMAIL']
    mail['Subject'] = subject
    mail.set_content(message)
    send_mail(mail)


def _telegram(subject, message):
    token = os.getenv('NOTICE_BOT_TOKEN', '')
    chat = os.getenv('NOTICE_CHAT_ID')
    if not chat or not re.fullmatch(r'[0-9]+:[A-Za-z0-9_-]+', token):
        raise ValueError()
    data = urllib.parse.urlencode({'chat_id': chat, 'text': (subject + '\n' + message)[:4000]}).encode()
    with urllib.request.urlopen(f'https://api.telegram.org/bot{token}/sendMessage', data, timeout=15) as res:
        if not json.load(res).get('ok'):
            raise ValueError()


def _deliver(subject, message, attempts):
    pending = {}
    if os.getenv('NOTICE_EMAIL'):
        pending['email'] = _email
    if os.getenv('NOTICE_BOT_TOKEN') or os.getenv('NOTICE_CHAT_ID'):
        pending['Telegram'] = _telegram
    for attempt in range(attempts):
        if not pending:
            break
        if attempt:
            time.sleep(2 ** attempt)
        for name, deliver in list(pending.items()):
            try:
                deliver(subject, message)
            except Exception:
                log.warning('Delivery failed for %s on attempt %d', name, attempt + 1)
            else:
                del pending[name]
    return not pending


def notify(message, subject='ShellSentry'):
    return _deliver(subject, message, 1)


def _ping(url):
    try:
        with urllib.request.urlopen(url, timeout=15) as response:
            if not 200 <= response.status < 300:
                raise ValueError()
    except Exception:
        log.warning('Heartbeat failed')


class Dispatcher:
    """Batch identical events and limit deliveries to one batch per interval."""

    def __init__(self, interval=5, window=1, capacity=256, state=None):
        self.outbox = Outbox(state, capacity) if state else None
        self.url = os.getenv('NOTICE_HEARTBEAT_URL')
        self.period = int(os.getenv('NOTICE_HEARTBEAT_SECONDS') or 10800)
        if self.url and (not self.url.startswith('https://') or self.period < 60):
            raise ValueError('Heartbeat requires HTTPS and at least 60 seconds')
        self.storage_ok = True
        self.next_ping = 0
        self.ping = None
        self.interval, self.window, self.capacity = interval, window, capacity
        self.pending = {}
        self.dropped = 0
        self.ready = threading.Condition()
        self.closed = False
        self.worker = threading.Thread(target=self._run, daemon=True)
        self.worker.start()

    def heartbeat(self):
        # Only a progressing monitor can schedule a ping.
        now = time.monotonic()
        if self.url and self.storage_ok and self.worker.is_alive() and not self.closed and now >= self.next_ping:
            if self.ping and self.ping.is_alive():
                return
            self.next_ping = now + self.period
            self.ping = threading.Thread(target=_ping, args=(self.url,), daemon=True)
            self.ping.start()

    def send(self, subject, text):
        key = (' '.join(subject.splitlines())[:256], text[:16000])
        with self.ready:
            if self.closed:
                return False
            if self.outbox:
                try:
                    accepted = self.outbox.put(key, bool(os.getenv('NOTICE_EMAIL')),
                                               bool(os.getenv('NOTICE_BOT_TOKEN') or os.getenv('NOTICE_CHAT_ID')))
                except sqlite3.Error:
                    self.storage_ok = False
                    log.error('Notification storage unavailable')
                    return False
                self.storage_ok = accepted
                self.ready.notify()
                return accepted
            if len(self.pending) >= self.capacity and key not in self.pending:
                self.dropped += 1
                return False
            self.pending[key] = self.pending.get(key, 0) + 1
            self.ready.notify()
            return True

    def _drain(self):
        channels = [('email', _email, 32000), ('telegram', _telegram, 3600)]
        delay = self.interval
        while True:
            with self.ready:
                self.ready.wait_for(lambda: self.closed or any(
                    self.outbox.batch(name) for name, _, _ in channels))
                if not self.closed:
                    self.ready.wait_for(lambda: self.closed, timeout=self.window)
            failed = False
            for name, deliver, limit in channels:
                batch, parts, length = [], [], 0
                for row in self.outbox.batch(name):
                    _, subject, text, copies = row
                    part = f'[{copies}x] {subject}\n{text}'
                    if batch and length + len(part) + 2 > limit:
                        break
                    batch.append(row)
                    parts.append(part[:limit])
                    length += len(part) + 2
                if not batch:
                    continue
                try:
                    if len(batch) == 1 and batch[0][3] == 1:
                        deliver(batch[0][1], batch[0][2])
                    else:
                        total = sum(row[3] for row in batch)
                        deliver(f'ShellSentry: {total} events', '\n\n'.join(parts))
                except Exception:
                    log.warning('Delivery failed for %s, retaining pending alerts', name)
                    failed = True
                else:
                    self.outbox.acknowledge(name, batch)
            with self.ready:
                if self.closed:
                    return
                self.ready.wait_for(lambda: self.closed, timeout=delay)
                if self.closed:
                    return
            delay = min(300, delay * 2) if failed else self.interval

    def _run(self):
        if self.outbox:
            try:
                self._drain()
            except sqlite3.Error:
                log.error('Alert storage failed, delivery worker stopped')
            return
        earliest = 0
        while True:
            with self.ready:
                self.ready.wait_for(lambda: self.pending or self.closed)
                if not self.pending:
                    return
                delay = max(self.window, earliest - time.monotonic())
                self.ready.wait_for(lambda: self.closed, timeout=delay)
                batch, dropped = self.pending, self.dropped
                self.pending, self.dropped = {}, 0
            count = sum(batch.values()) + dropped
            if count == 1:
                subject, text = next(iter(batch))
            else:
                subject = f'ShellSentry: {count} events ({len(batch)} distinct, {dropped} dropped)'
                text = '\n\n'.join(f'[{n}x] {s}\n{t}' for (s, t), n in batch.items())[:32000]
            _deliver(subject, text, 3)
            earliest = time.monotonic() + self.interval

    def close(self):
        with self.ready:
            self.closed = True
            self.ready.notify_all()
        self.worker.join(timeout=30)
        if self.worker.is_alive():
            log.warning('Alert delivery still pending at shutdown')
        elif self.outbox:
            self.outbox.db.close()

"""Bounded at-least-once queue, with one acknowledgement per channel."""
import logging
import sqlite3
import threading


class Outbox:
    def __init__(self, state, capacity):
        self.capacity = capacity
        self.lock = threading.Lock()
        self.db = sqlite3.connect(state / 'alerts.sqlite3', check_same_thread=False, timeout=1)
        self.db.execute('PRAGMA synchronous=FULL')
        self.db.execute('''CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT, subject TEXT, message TEXT,
            copies INTEGER, email INTEGER, telegram INTEGER)''')

    def put(self, key, email, telegram):
        if not (email or telegram):
            return True
        with self.lock, self.db:
            values = (*key, email, telegram)
            updated = self.db.execute('''UPDATE alerts SET copies=copies+1
                WHERE subject=? AND message=? AND email=? AND telegram=?''', values)
            if updated.rowcount:
                return True
            if self.db.execute('SELECT count(*) FROM alerts').fetchone()[0] >= self.capacity:
                logging.error('Notification outbox full, dropping new event')
                return False
            self.db.execute('''INSERT INTO alerts(subject,message,email,telegram,copies)
                               VALUES (?,?,?,?,1)''', values)
            return True

    def batch(self, channel):
        if channel not in ('email', 'telegram'):
            raise ValueError('Unknown channel')
        with self.lock:
            return self.db.execute(f'''SELECT id,subject,message,copies FROM alerts
                WHERE {channel}=1 ORDER BY id LIMIT 64''').fetchall()

    def acknowledge(self, channel, rows):
        if channel not in ('email', 'telegram'):
            raise ValueError('Unknown channel')
        with self.lock, self.db:
            for ident, _, _, copies in rows:
                # Retain duplicates received during the network request.
                self.db.execute(f'UPDATE alerts SET {channel}=0 WHERE id=? AND copies=?',
                                (ident, copies))
            self.db.execute('DELETE FROM alerts WHERE email=0 AND telegram=0')

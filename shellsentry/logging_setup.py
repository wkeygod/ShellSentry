"""JSON events on stderr (journald) and in a bounded, private log."""
import json
import logging
from logging.handlers import RotatingFileHandler


class JsonFormatter(logging.Formatter):
    def format(self, record):
        return json.dumps(dict(timestamp=record.created, level=record.levelname,
                               component=record.name, message=record.getMessage(),
                               **getattr(record, 'fields', {})))


def configure(path=None):
    handlers = [logging.StreamHandler()]
    if path:
        handlers.append(RotatingFileHandler(path, maxBytes=2097152, backupCount=4))
    for handler in handlers:
        handler.setFormatter(JsonFormatter())
    logging.basicConfig(level=logging.INFO, handlers=handlers, force=True)

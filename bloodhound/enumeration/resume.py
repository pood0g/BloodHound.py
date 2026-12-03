import os
import json
import logging
import tempfile
import codecs

class ResumeState(object):
    def __init__(self, statefile='.bloodhound-state.json'):
        self.statefile = statefile
        self.timestamp = ""
        self.file_prefix = None
        self.domain = ""
        self.collect = []
        self.completed_computers = set()
        self.failed_computers = set()

    def save(self):
        data = {
            "version": 1,
            "timestamp": self.timestamp,
            "file_prefix": self.file_prefix,
            "domain": self.domain,
            "collect": list(self.collect),
            "completed_computers": list(self.completed_computers),
            "failed_computers": list(self.failed_computers),
        }
        dirname = os.path.dirname(self.statefile) or '.'
        fd, tmppath = tempfile.mkstemp(dir=dirname, suffix='.tmp')
        try:
            with os.fdopen(fd, 'w') as f:
                json.dump(data, f)
            os.replace(tmppath, self.statefile)
        except:
            try:
                os.unlink(tmppath)
            except OSError:
                pass
            raise

    def load(self):
        with codecs.open(self.statefile, 'r', 'utf-8') as f:
            data = json.load(f)
        self.timestamp = data.get('timestamp', '')
        self.file_prefix = data.get('file_prefix')
        self.domain = data.get('domain', '')
        self.collect = data.get('collect', [])
        self.completed_computers = set(data.get('completed_computers', []))
        self.failed_computers = set(data.get('failed_computers', []))
        logging.info('Loaded resume state: %d completed computers, %d failed',
                     len(self.completed_computers), len(self.failed_computers))

    def mark_computer_done(self, hostname, failed=False):
        if failed:
            self.failed_computers.add(hostname)
        else:
            self.completed_computers.add(hostname)

    def is_computer_done(self, hostname):
        return hostname in self.completed_computers

    def cleanup(self):
        try:
            os.unlink(self.statefile)
        except OSError:
            pass


def load_partial_computers(filename):
    if not os.path.exists(filename):
        return []
    try:
        with codecs.open(filename, 'r', 'utf-8') as f:
            data = json.load(f)
        return data.get('data', [])
    except (json.JSONDecodeError, ValueError):
        pass
    try:
        with codecs.open(filename, 'r', 'utf-8') as f:
            raw = f.read()
        idx = raw.find('"data":[')
        if idx == -1:
            return []
        start = idx + len('"data":[')
        entries = []
        depth = 0
        entry_start = None
        for i in range(start, len(raw)):
            ch = raw[i]
            if ch == '{' and depth == 0:
                entry_start = i
                depth = 1
            elif ch == '{':
                depth += 1
            elif ch == '}':
                depth -= 1
                if depth == 0 and entry_start is not None:
                    try:
                        entry = json.loads(raw[entry_start:i+1])
                        entries.append(entry)
                    except (json.JSONDecodeError, ValueError):
                        pass
                    entry_start = None
            elif ch == ']' and depth == 0:
                break
        logging.info('Recovered %d entries from partial output file %s', len(entries), filename)
        return entries
    except Exception as e:
        logging.warning('Could not read partial output file %s: %s', filename, str(e))
        return []

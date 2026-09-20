#!/usr/bin/env python3
"""Scheduled security checks. JSON evidence and retryable HTTPS notifications."""
from __future__ import annotations

import argparse
import datetime as dt
import fcntl
import hashlib
import json
import os
from pathlib import Path
import signal
import socket
import stat
import subprocess
import tempfile
import time
import urllib.parse
import urllib.request
import uuid


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ValueError('Notification redirects are not allowed')


def atomic_json(path, data):
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, name = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, 'w') as stream:
            json.dump(data, stream, ensure_ascii=False, indent=2)
            stream.write('\n')
        os.replace(name, path)
    finally:
        Path(name).unlink(missing_ok=True)


def run_command(argv, timeout=120, env=None):
    """Bound log memory and kill the process group on timeout."""
    with tempfile.TemporaryFile() as output:
        process = subprocess.Popen(argv, stdout=output, stderr=subprocess.STDOUT,
                                   env=env, start_new_session=True)
        try:
            code = process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait()
            code = 124
        length = output.tell()
        output.seek(max(0, length - 65536))
        return (125 if code == 0 and length > 65536 else code), output.read().decode(errors='replace')


def row(name, expected, actual, ok=None):
    return dict(check=name, expected=expected, actual=actual,
                status='SKIP' if ok is None else 'PASS' if ok else 'FAIL')


def normalize_nft(document):
    """Ignore runtime handles/counters and timed knock members, retain policy."""
    if isinstance(document, list):
        return [normalize_nft(item) for item in document
                if not isinstance(item, dict) or 'metainfo' not in item]
    if isinstance(document, dict):
        result = {key: normalize_nft(value) for key, value in document.items()
                  if key not in {'handle', 'packets', 'bytes', 'expires'}}
        if result.get('name') == 'allowed_knockers' and result.get('type') == 'ipv4_addr':
            result.pop('elem', None)
        return result
    return document


class Monitor:
    def __init__(self, config, runner=run_command):
        self.config = config
        self.root = Path(config.get('state_dir', '/var/lib/linux-hardening'))
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.runner = runner
        origin = self.root / 'installed-at.json'
        if not origin.exists():
            atomic_json(origin, {'timestamp': time.time()})
        self.installed_at = json.loads(origin.read_text())['timestamp']
        self.expected_since = {}
        jobs = config.get('scheduled_jobs', []) + (['backup', 'backup-verify'] if config.get('restic_enabled') else [])
        for name in jobs:
            expected = self.root / f'{name}-expected-since.json'
            if not expected.exists():
                atomic_json(expected, {'timestamp': time.time()})
            self.expected_since[name] = json.loads(expected.read_text())['timestamp']

    def command_check(self, name, args, expected='exit 0', timeout=120):
        code, output = self.runner(args, timeout=timeout)
        return row(name, expected, {'exit': code, 'output': output}, code == 0)

    def health(self):
        result = []
        for service in self.config['services']:
            result.append(self.command_check('service:' + service,
                                             ['systemctl', 'is-active', service], 'active'))
        for name, expected in self.config['sysctl'].items():
            code, value = self.runner(['sysctl', '-n', name])
            result.append(row('sysctl:' + name, str(expected), value.strip(),
                              code == 0 and value.strip() == str(expected)))
        code, output = self.runner(['/usr/sbin/sshd', '-T'])
        ssh = dict(line.split(None, 1) for line in output.splitlines() if ' ' in line)
        for name, expected in self.config['ssh_expected'].items():
            result.append(row('ssh:' + name, expected, ssh.get(name),
                              code == 0 and ssh.get(name) == expected))
        result.append(self.command_check('fail2ban:sshd', ['fail2ban-client', 'status', 'sshd']))
        code, policy = self.runner(['nft', '--json', 'list', 'table', 'inet', 'hardening'])
        reference = Path('/etc/linux-hardening/firewall-expected.json')
        try:
            matches = code == 0 and normalize_nft(json.loads(policy)) == normalize_nft(json.loads(reference.read_text()))
        except (OSError, ValueError):
            matches = False
        result.append(row('firewall:policy', 'owned table matches applied policy', matches, matches))
        code, audit = self.runner(['auditctl', '-l'])
        for path in ['/etc/passwd', '/etc/shadow', '/etc/sudoers', '/etc/ssh/sshd_config']:
            # A partial path match must not count as the requested watch.
            tokens = [line.split() for line in audit.splitlines()]
            found = any(len(parts) >= 2 and parts[0] == '-w' and parts[1] == path for parts in tokens)
            result.append(row('audit:' + path, 'watch loaded', found, code == 0 and found))
        definitions = list(Path(self.config['clamav_database_dir']).glob('*.c[lv]d'))
        ages = [(time.time() - path.stat().st_mtime) / 3600 for path in definitions]
        age = min(ages) if ages else None
        maximum = self.config['signature_max_age_hours']
        result.append(row('clamav:signatures', f'age <= {maximum} h', age,
                          age is not None and 0 <= age <= maximum))
        for name, hours in [('aide', 30), ('clamav', 30)]:
            if name not in self.config.get('scheduled_jobs', []):
                continue
            path = self.root / f'{name}-latest.json'
            record = json.loads(path.read_text()) if path.exists() else {}
            timestamp = record.get('timestamp', 0)
            result.append(row('last-check:' + name, f'PASS in last {hours} h',
                              {'status': record.get('status', 'NOT_RUN'), 'timestamp': timestamp},
                              None if not record and time.time() - self.expected_since.get(name, self.installed_at) < hours * 3600 else
                              record.get('status') == 'PASS' and time.time() - timestamp < hours * 3600))
        if self.config.get('restic_enabled'):
            for name, hours in [('backup', 30), ('backup-verify', 192)]:
                path = self.root / f'{name}-latest.json'
                record = json.loads(path.read_text()) if path.exists() else {}
                result.append(row('last-check:' + name, f'PASS in last {hours} h', record.get('status', 'NOT_RUN'),
                                  None if not record and time.time() - self.expected_since.get(name, self.installed_at) < hours * 3600 else
                                  record.get('status') == 'PASS' and time.time() - record.get('timestamp', 0) < hours * 3600))
        result.append(row('notifications:external', 'HTTPS endpoint configured',
                          bool(self.config.get('webhook_url')), True if self.config.get('webhook_url') else None))
        result.append(row('backup:external', 'external repository configured',
                          self.config.get('restic_enabled', False), True if self.config.get('restic_enabled') else None))
        result += self.permissions() + self.mac()
        return result

    def permissions(self):
        result = []
        for item in self.config['protected_files']:
            try:
                info = Path(item['path']).lstat()
                mode = stat.S_IMODE(info.st_mode)
                ok = stat.S_ISREG(info.st_mode) and info.st_uid == 0 and mode == int(item['mode'], 8)
                result.append(row('permissions:' + item['path'], 'root:' + item['mode'],
                                  f'uid={info.st_uid},mode={mode:04o}', ok))
            except OSError as error:
                result.append(row('permissions:' + item['path'], item['mode'], str(error), False))
        for path in ['/tmp', '/var/tmp', '/dev/shm']:
            code, output = self.runner(['findmnt', '-n', '-o', 'OPTIONS', '-T', path])
            missing = sorted({'nodev', 'nosuid', 'noexec'} - set(output.strip().split(',')))
            required = path in self.config.get('required_mounts', [])
            result.append(row('mount:' + path, 'nodev,nosuid,noexec',
                              {'options': output.strip(), 'missing': missing},
                              code == 0 and not missing if required else None))
        return result

    def mac(self):
        result = []
        if self.config['os_family'] == 'Debian':
            path = Path('/sys/kernel/security/apparmor/profiles')
            profiles = path.read_text().splitlines() if path.exists() else []
            for name in self.config['apparmor_profiles']:
                result.append(row('apparmor:' + name, 'enforce',
                                  next((p for p in profiles if p.startswith(name + ' (')), 'missing'),
                                  name + ' (enforce)' in profiles))
            code, processes = self.runner(['ps', '-e', '-o', 'pid=,comm='])
            for process in self.config.get('apparmor_processes', []):
                pids = [line.split()[0] for line in processes.splitlines()
                        if len(line.split()) == 2 and line.split()[1] == process['name']]
                contexts = []
                for pid in pids:
                    try:
                        attr = Path('/proc') / pid / 'attr/apparmor/current'
                        if not attr.exists():
                            attr = Path('/proc') / pid / 'attr/current'
                        contexts.append(attr.read_text().strip())
                    except OSError:
                        contexts.append('unreadable')
                expected = process['profile'] + ' (enforce)'
                result.append(row('apparmor:process:' + process['name'], expected, contexts,
                                  code == 0 and bool(contexts) and all(c == expected for c in contexts)))
        else:
            code, mode = self.runner(['getenforce'])
            result.append(row('selinux:mode', 'Enforcing', mode.strip(), code == 0 and mode.strip() == 'Enforcing'))
            code, processes = self.runner(['ps', '-e', '-o', 'label=,comm='])
            for name in self.config['selinux_processes']:
                labels = [line.split()[0] for line in processes.splitlines()
                          if len(line.split()) == 2 and line.split()[1] == name]
                confined = labels and all('unconfined' not in label for label in labels)
                result.append(row('selinux:process:' + name, 'running in confined domain', labels, bool(code == 0 and confined)))
        return result

    def privilege_inventory(self):
        # Inventory only: arbitrary removal can break sudo, ping and applications.
        result = []
        for args, name in [(['find', '/usr', '/bin', '/sbin', '-xdev', '-type', 'f',
                             '(', '-perm', '-4000', '-o', '-perm', '-2000', ')', '-print'], 'suid-sgid'),
                           (['getcap', '-r', '/usr', '/bin', '/sbin'], 'capabilities')]:
            code, output = self.runner(args, timeout=600)
            current = sorted(set(output.splitlines()))
            path = self.root / (name + '-baseline.json')
            if code:
                result.append(row(name, 'successful inventory', output, False))
            elif not path.exists():
                atomic_json(path, current)
                result.append(row(name, 'review initial inventory', current, None))
            else:
                previous = json.loads(path.read_text())
                delta = {'added': sorted(set(current) - set(previous)), 'removed': sorted(set(previous) - set(current))}
                result.append(row(name, 'unchanged baseline', delta, not any(delta.values())))
        return result

    def backup(self, verify=False):
        if not self.config.get('restic_enabled'):
            return [row('restic', 'configured external repository', 'not configured')]
        env = os.environ | self.config['restic_environment']
        env['RESTIC_REPOSITORY'] = self.config['restic_repository']
        env['RESTIC_PASSWORD_FILE'] = '/etc/linux-hardening/restic-password'
        host = self.config.get('backup_host', socket.gethostname())
        def call(args, label):
            code, _ = self.runner(['restic'] + args, timeout=7200, env=env)
            # Do not copy repository URLs or credential-bearing stderr to notifications.
            return row(label, 'exit 0', {'exit': code}, code == 0)
        if verify:
            checked = call(['check', '--read-data-subset=5%'], 'restic:repository-check')
            if checked['status'] == 'FAIL':
                return [checked]
            with tempfile.TemporaryDirectory(prefix='hardening-restore-') as directory:
                restored = call(['restore', 'latest', '--host', host, '--tag', 'linux-hardening',
                                 '--target', directory, '--verify'], 'restic:restore-verify')
            return [checked, restored]
        result = call(['backup', '--host', host, '--tag', 'linux-hardening', '--'] + self.config['backup_paths'], 'restic:backup')
        if result['status'] != 'PASS':
            return [result]
        retention = call(['forget', '--host', host, '--tag', 'linux-hardening',
                          '--keep-daily', str(self.config['keep_daily']),
                          '--keep-weekly', str(self.config['keep_weekly']),
                          '--keep-monthly', str(self.config['keep_monthly'])], 'restic:retention')
        return [result, retention]

    def execute(self, job):
        if job == 'health':
            return self.health()
        if job == 'inventory':
            return self.privilege_inventory()
        if job in ('backup', 'backup-verify'):
            return self.backup(job == 'backup-verify')
        args = self.config['aide_command'] if job == 'aide' else [
            'clamscan', '--recursive', '--infected', '--cross-fs=no', '--'] + self.config['scan_paths']
        return [self.command_check(job, args, 'exit 0 (no changes/detections/errors)', timeout=14400)]

    def record(self, job, results):
        stamp = time.time()
        status = 'FAIL' if any(r['status'] == 'FAIL' for r in results) else 'PASS' if any(r['status'] == 'PASS' for r in results) else 'SKIP'
        record = dict(job=job, host=socket.gethostname(), timestamp=stamp, status=status, checks=results)
        previous_path = self.root / f'{job}-latest.json'
        previous = json.loads(previous_path.read_text()) if previous_path.exists() else {}
        ident = dt.datetime.now(dt.timezone.utc).strftime('%Y%m%dT%H%M%S') + '-' + uuid.uuid4().hex[:8]
        atomic_json(self.root / 'history' / f'{ident}-{job}.json', record)
        atomic_json(previous_path, record)
        failed_names = sorted(r['check'] for r in results if r['status'] == 'FAIL')
        fingerprint = hashlib.sha256(json.dumps([status, failed_names]).encode()).hexdigest()
        if fingerprint != previous.get('fingerprint') and (status == 'FAIL' or previous.get('status') == 'FAIL'):
            atomic_json(self.root / 'outbox' / (ident + '.json'), dict(
                id=ident, host=record['host'], job=job, status=status, failed_checks=failed_names, timestamp=stamp))
        record['fingerprint'] = fingerprint
        atomic_json(previous_path, record)
        print(json.dumps(record, ensure_ascii=False))
        return status != 'FAIL'

    def deliver(self):
        endpoint = self.config.get('webhook_url', '')
        if not endpoint:
            return
        url = urllib.parse.urlsplit(endpoint)
        if url.scheme != 'https' or not url.hostname or url.username or url.password:
            raise ValueError('Webhook requires HTTPS without embedded credentials')
        opener = urllib.request.build_opener(NoRedirect())
        for path in sorted((self.root / 'outbox').glob('*.json'))[:100]:
            headers = {'Content-Type': 'application/json'}
            if self.config.get('webhook_token'):
                headers['Authorization'] = 'Bearer ' + self.config['webhook_token']
            request = urllib.request.Request(endpoint, data=path.read_bytes(), headers=headers, method='POST')
            with opener.open(request, timeout=15) as response:
                if not 200 <= response.status < 300:
                    raise ValueError('Webhook rejected notification')
            path.unlink()

    def cleanup(self):
        cutoff = time.time() - self.config.get('retention_days', 30) * 86400
        for path in (self.root / 'history').glob('*.json'):
            if path.is_file() and not path.is_symlink() and path.stat().st_mtime < cutoff:
                path.unlink()
        # Unsent notifications are deliberately retained.


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('job', choices=['health', 'aide', 'clamav', 'inventory', 'backup', 'backup-verify', 'deliver'])
    parser.add_argument('--config', default='/etc/linux-hardening/monitoring.json')
    args = parser.parse_args()
    os.umask(0o077)
    monitor = Monitor(json.loads(Path(args.config).read_text()))
    with (monitor.root / (args.job + '.lock')).open('w') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return 0
        success = True
        if args.job != 'deliver':
            try:
                results = monitor.execute(args.job)
            except Exception as error:
                results = [row(args.job, 'successful check', type(error).__name__, False)]
            success = monitor.record(args.job, results)
        try:
            # Separate queue lock prevents simultaneous webhook deliveries.
            with (monitor.root / 'delivery.lock').open('w') as delivery:
                fcntl.flock(delivery, fcntl.LOCK_EX)
                monitor.deliver()
        except Exception as error:
            print(json.dumps({'notification_delivery': 'FAIL', 'error': type(error).__name__}))
            success = False
        monitor.cleanup()
        return 0 if success else 1


if __name__ == '__main__':
    raise SystemExit(main())

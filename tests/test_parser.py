import os
import tempfile
import unittest

from userwatch.model import Interpreter, Store
from userwatch.parser import Assembler, parse_line
from userwatch.rules import build_rules
from userwatch.security import CRITICAL, command_severity, mask
from userwatch.sources import Tailer


def line(rtype, body, serial=1, ts="1798600000.100"):
    return f"type={rtype} msg=audit({ts}:{serial}): {body}"


def hexa(text):
    return text.encode().hex().upper()


def syscall(serial=1, num=59, auid=1001, uid=1001, extra="", pid=500):
    return line("SYSCALL", f'arch=c000003e syscall={num} success=yes exit=0 {extra} ppid=400 pid={pid} '
                f'auid={auid} uid={uid} gid=1001 euid={uid} tty=pts0 ses=7 comm="x" '
                f'exe="/usr/bin/x" key="uw_1001_exec"', serial)


def execve(args, serial=1):
    return line("EXECVE", f"argc={len(args)} " + " ".join(f'a{i}="{a}"' for i, a in enumerate(args)), serial)


class Base(unittest.TestCase):
    def setUp(self):
        self.asm = Assembler()
        self.it = Interpreter(1001, "amadou", ["/etc"])

    def run_lines(self, *lines):
        events = [e for l in lines for e in self.asm.feed(l)] + self.asm.flush(force=True)
        return [a for e in events for a in self.it.interpret(e)]


class Parsing(Base):
    def test_one_command_per_event(self):
        lines = [syscall(), execve(["ls", "-la"]), line("CWD", 'cwd="/tmp"'),
                 line("PATH", 'item=0 name="/usr/bin/ls" nametype=NORMAL'),
                 line("PROCTITLE", "proctitle=6C73002D6C61")]
        result = self.run_lines(*lines, *lines)  # relecture = aucun doublon
        self.assertEqual([(a.kind, a.text, a.cwd) for a in result], [("cmd", "ls -la", "/tmp")])

    def test_hex_and_split_arguments(self):
        value = hexa("echo hello world")
        record = line("EXECVE", f"argc=3 a0=\"sh\" a1=\"-c\" a2_len=32 a2[0]={value[:11]}")
        rest = line("EXECVE", f"a2[1]={value[11:]}")
        cmd = self.run_lines(syscall(), record, rest)[0]
        self.assertEqual(cmd.argv, ["sh", "-c", "echo hello world"])

    def test_interleaved_events(self):
        result = self.run_lines(syscall(1), syscall(2), execve(["id"], 2), execve(["pwd"], 1))
        self.assertEqual(sorted(a.text for a in result), ["id", "pwd"])

    def test_auid_survives_sudo(self):
        cmd = self.run_lines(syscall(uid=0), execve(["whoami"]))[0]
        self.assertEqual((cmd.auid, cmd.euid), (1001, 0))

    def test_other_users_ignored(self):
        self.assertEqual(self.run_lines(syscall(auid=1002, uid=1002), execve(["ls"])), [])

    def test_config_change_not_activity(self):
        change = line("CONFIG_CHANGE", "auid=1002 ses=1 op=add_rule key=(null) res=1")
        self.assertEqual(self.run_lines(change, syscall(auid=1002)), [])

    def test_malformed_and_incomplete(self):
        self.assertEqual(self.run_lines("garbage", line("EXECVE", 'argc=1 a0="ls"')), [])
        self.assertEqual(self.asm.malformed, 1)

    def test_enriched_and_control_characters(self):
        cmd = self.run_lines(syscall() + '\x1dSYSCALL=execve AUID="amadou"',
                             line("EXECVE", f"argc=2 a0=\"echo\" a1={hexa(chr(27) + '[2J')}"))[0]
        self.assertNotIn("\x1b", cmd.text)

    def test_exit_code_attached(self):
        store = Store()
        for a in self.run_lines(syscall(1), execve(["false"], 1), syscall(2, num=231, extra="a0=1")):
            store.add(a)
        self.assertEqual(store.recent("cmd")[0].result, "1")


class Records(Base):
    def test_sudo(self):
        record = line("USER_CMD", "pid=9 uid=1001 auid=1001 ses=7 msg='cwd=\"/home/amadou\" "
                      f"cmd={hexa('systemctl restart traefik')} exe=\"/usr/bin/sudo\" terminal=pts/0 res=success'")
        a = self.run_lines(record)[0]
        self.assertEqual((a.kind, a.text, a.result, a.severity),
                         ("sudo", "systemctl restart traefik", "ok", CRITICAL))

    def test_ssh(self):
        record = line("USER_START", "pid=9 uid=0 auid=1001 ses=7 msg='op=PAM:session_open acct=\"amadou\" "
                      "exe=\"/usr/sbin/sshd\" hostname=1.2.3.4 addr=1.2.3.4 terminal=ssh res=success'")
        a = self.run_lines(record)[0]
        self.assertEqual((a.text, a.addr, a.ses), ("connexion", "1.2.3.4", "7"))

    def test_file_rename(self):
        lines = [syscall(num=82), line("CWD", 'cwd="/etc"'),
                 line("PATH", 'item=0 name="/etc/" nametype=PARENT'),
                 line("PATH", 'item=1 name="a.conf" nametype=DELETE'),
                 line("PATH", 'item=2 name="b.conf" nametype=CREATE'), line("PROCTITLE", "proctitle=6D76")]
        a = self.run_lines(*lines)[0]
        self.assertEqual((a.operation, a.text), ("renommage", "/etc/a.conf → /etc/b.conf"))

    def test_read_only_open_ignored(self):
        self.assertEqual(self.run_lines(syscall(num=257, extra="a2=0"),
                                        line("PATH", 'item=0 name="/etc/hosts" nametype=NORMAL')), [])


class Misc(unittest.TestCase):
    def test_masking(self):
        out = " ".join(mask(["mysql", "-pS3cret"]) + mask(["x", "API_KEY=abc"]) + mask(["x", "--token", "zzz"]))
        for secret in ("S3cret", "abc", "zzz"):
            self.assertNotIn(secret, out)
        self.assertEqual(mask(["mkdir", "-p", "a"]), ["mkdir", "-p", "a"])

    def test_severity(self):
        self.assertEqual(command_severity("/usr/bin/docker compose down"), CRITICAL)
        self.assertLess(command_severity("systemctl status nginx"), CRITICAL)

    def test_rules_scoped_to_user(self):
        for rule in build_rules(1001, ["/etc"], machine="x86_64"):
            self.assertIn("1001", rule)
            self.assertIn("key=uw_1001_", rule)

    def test_tail_partial_line_and_rotation(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "audit.log")
            with open(path, "w") as f:
                f.write("a\nb")
            tail = Tailer(path, 1000)
            self.assertEqual(tail.poll(), ["a"])
            with open(path, "a") as f:
                f.write("c\n")
            self.assertEqual(tail.poll(), ["bc"])
            os.rename(path, path + ".1")
            with open(path, "w") as f:
                f.write("d\n")
            self.assertEqual(tail.poll() + tail.poll(), ["d"])
            tail.close()

    def test_header_node(self):
        self.assertEqual(parse_line("node=vps " + line("EOE", ""))[0], "vps")


if __name__ == "__main__":
    unittest.main()

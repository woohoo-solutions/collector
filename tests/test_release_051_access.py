"""0.5.1: what may leave this machine in clear, and over which connection.

Each class is one defect of 0.5.0, reproduced against fakes and local
servers only; its test failed on 0.5.0.
"""

from __future__ import annotations

import sys
import tempfile
import textwrap
import types
import unittest
from pathlib import Path

from netstate import collector, legacyssh
from tests.test_access_policy import (
    ADDRESS,
    ED25519_KEY,
    GEX_TOO_SMALL,
    PORT_CLOSED,
    LadderTestCase,
)
from tests.test_collector_enable import CONNECT_FAILED, KEX_REFUSED

try:
    import unicon  # noqa: F401 - imported only to learn whether it is installed
    HAVE_UNICON = True
except Exception:  # noqa: BLE001 - any import failure means "not here"
    HAVE_UNICON = False


class NoLegacySshNeverEndsInTelnet(LadderTestCase):
    """--no-legacy-ssh: a device that needs legacy algorithms is reported, not logged into in clear."""

    def test_a_group_exchange_modulus_under_2048_is_not_sent_to_telnet(self):
        device = self.device(GEX_TOO_SMALL, "sw-1#\n", errors=[CONNECT_FAILED, None])
        self.relay(device)
        outcome = self.collect(device, allow_legacy_ssh=False, no_legacy_ssh=True)

        self.assertFalse(outcome.connected)
        self.assertIsNone(outcome.protocol)
        self.assertEqual([step["protocol"] for step in device.steps], ["ssh"])
        self.patched["port_answers"].assert_not_called()
        self.assertIn("telnet was not tried", outcome.error)

    def test_every_kind_the_relay_was_kept_from_stays_off_telnet(self):
        for dialog in (GEX_TOO_SMALL, KEX_REFUSED):
            with self.subTest(dialog=dialog):
                device = self.device(dialog, "sw-1#\n", errors=[CONNECT_FAILED, None])
                self.relay(device)
                outcome = self.collect(device, allow_legacy_ssh=False)
                self.assertNotEqual(outcome.protocol, "telnet")
                self.assertNotEqual(outcome.ssh_client, legacyssh.CLIENT_NAME)
                self.assertNotIn("telnet", [step["protocol"] for step in device.steps])

    def test_a_port_nobody_listens_on_still_goes_to_telnet_as_documented(self):
        # Rung 4's own case: no SSH at all, nothing legacy SSH would fix.
        device = self.device(PORT_CLOSED, "sw-1#\n", errors=[CONNECT_FAILED, None])
        outcome = self.collect(device, allow_legacy_ssh=False, no_legacy_ssh=True)
        self.assertEqual(outcome.protocol, "telnet")


class NoLegacySshCoversTheTestbedsOwnOptions(LadderTestCase):
    """--no-legacy-ssh is final: legacy algorithms `finalize` wrote into the testbed are not offered."""

    def test_the_legacy_options_in_the_testbed_are_not_passed_to_ssh(self):
        device = self.device("sw-1#\n", connection={
            "protocol": "ssh", "ip": ADDRESS,
            "ssh_options": "-o KexAlgorithms=+diffie-hellman-group1-sha1 -o ConnectTimeout=5",
        })
        outcome = self.collect(device, allow_legacy_ssh=False, no_legacy_ssh=True)
        offered = " ".join(str(step["ssh_options"] or "") for step in device.steps)
        self.assertNotIn("diffie-hellman-group1-sha1", offered)
        self.assertIn("ConnectTimeout=5", offered)
        # Recorded for the report and for DiscoNet, algorithm names only.
        self.assertEqual(outcome.as_dict()["testbed_legacy_ssh_removed"],
                         "-o KexAlgorithms=+diffie-hellman-group1-sha1")
        self.assertNotIn("ConnectTimeout", outcome.as_dict()["testbed_legacy_ssh_removed"])

    def test_without_the_flag_they_are_offered_as_before(self):
        device = self.device("sw-1#\n", connection={
            "protocol": "ssh", "ip": ADDRESS, "ssh_options": "-o KexAlgorithms=+diffie-hellman-group1-sha1",
        })
        self.collect(device)
        self.assertIn("diffie-hellman-group1-sha1", str(device.steps[0]["ssh_options"]))


class EverySpellingOfTelnetIsTelnet(unittest.TestCase):
    """--no-telnet refuses a literal command whatever the telnet program is called, and wherever it stands."""

    CLEAR = (
        "telnet 192.0.2.1", "/usr/bin/telnet 192.0.2.1", "inetutils-telnet 192.0.2.1",
        "telnet.netkit 192.0.2.1 23", "busybox telnet 192.0.2.1", "nc 192.0.2.1 23",
        "/bin/nc 192.0.2.1 2001", "socat - TCP:192.0.2.1:23", "ncat 192.0.2.1 23",
        "ssh -t bastion inetutils-telnet 192.0.2.1",
        # Round 2 (C1): not as the first word, and other spellings.
        "env nc 192.0.2.1 23", "sudo nc 192.0.2.1 2001", "busybox nc 192.0.2.1 2001",
        "ssh -t bastion nc 192.0.2.1 2001", "socat - TCP:192.0.2.1:2003", "rlogin 192.0.2.1",
        "rsh 192.0.2.1", "krb5-telnet 192.0.2.1", "TELNET 192.0.2.1",
        # Round 3: a command quoted inside the command, and RemoteCommand.
        "sh -c 'telnet x'", "ssh -t bastion 'telnet x'", 'ssh -t bastion "telnet 192.0.2.1"',
        "ssh -tt jump01 'telnet 192.0.2.1 23'", "ssh -t -o 'RemoteCommand telnet 192.0.2.1' bastion",
        "ssh -t b 'exec telnet x'", "ssh -t b 'socat - TCP:x:2001'", "ssh bastion;telnet 192.0.2.1",
        "script -qc 'telnet x' /dev/null", "ssh -t b 'nc 192.0.2.1 2001'",
        "ssh -t b 'sh -c \"telnet 192.0.2.1\"'",
    )
    ENCRYPTED = (
        "ssh -l netops 192.0.2.1", "ssh -o ProxyCommand='nc -X connect -x 192.0.2.9:3128 %h %p' 192.0.2.1",
        "ssh -o ConnectTimeout=23 192.0.2.23", "ssh pe-23", "ssh -p 2323 192.0.2.1",
        # Round 2 (C2): IPv6 ending in 23, a quoted option with 23 in it.
        "ssh -l admin 2001:db8::23", "ssh -o 'ConnectTimeout 23' 192.0.2.1",
        "ssh -oProxyCommand='nc %h %p' 192.0.2.1",
        # Round 3: SSH to port 23 is encrypted; -W and -J carry SSH.
        "ssh -p 23 192.0.2.1", "ssh -W 192.0.2.1:23 bastion", "ssh -J bastion 192.0.2.1",
    )

    def test_clear_text_commands(self):
        for command in self.CLEAR:
            with self.subTest(command=command):
                self.assertTrue(collector.is_clear_text_command(command))

    def test_ssh_commands(self):
        for command in self.ENCRYPTED:
            with self.subTest(command=command):
                self.assertFalse(collector.is_clear_text_command(command))

class ABannerThatQuotesARefusalIsNoSecondLogin(LadderTestCase):
    """A legacy-SSH retry only before a credential, and only from the client's own line."""

    BANNER = (
        "*** Notice: older clients fail with\n"
        "no matching cipher found. Their offer: aes128-cbc\n"
        "netops@192.0.2.12's password: \n"
        "Permission denied, please try again.\n"
    )

    def test_one_login_only(self):
        device = self.device(self.BANNER, "sw-1#\n", errors=[CONNECT_FAILED, None])
        outcome = self.collect(device)
        self.assertFalse(outcome.connected)
        self.assertEqual(len(device.steps), 1)

    def test_a_quote_inside_a_line_is_not_the_clients_refusal(self):
        self.assertIsNone(collector.legacy_ssh_fix(
            "Welcome. Old clients say: no matching cipher found. Their offer: aes128-cbc\n", None,
        ))


class NoLegacySshCoversEveryFormAndEveryHop(LadderTestCase):
    """--no-legacy-ssh: every spelling of a legacy algorithm option, on the device and its jump hosts."""

    def test_every_form_is_left_out(self):
        for options in (
            "-o KexAlgorithms=diffie-hellman-group1-sha1", "-o KexAlgorithms=^diffie-hellman-group14-sha1",
            '-o "Ciphers aes128-cbc"', "-o ciphers=+aes128-cbc", "-oMACs=hmac-md5", "-c 3des-cbc",
            "-m hmac-sha1", "-o HostKeyAlgorithms=+ssh-rsa", "-o PubkeyAcceptedKeyTypes=+ssh-dss",
            # Round 3: the tab forms and a short RSA key let in.
            '-o "KexAlgorithms\t+diffie-hellman-group1-sha1"', "-o KexAlgorithms=\t+diffie-hellman-group1-sha1",
            "-o RequiredRSASize=1024",
        ):
            with self.subTest(options=options):
                device = self.device("sw-1#\n", connection={"protocol": "ssh", "ip": ADDRESS, "ssh_options": options})
                outcome = self.collect(device, allow_legacy_ssh=False, no_legacy_ssh=True)
                self.assertIn(device.steps[0]["ssh_options"] or "", ("", None))
                self.assertTrue(outcome.as_dict().get("testbed_legacy_ssh_removed"))
                self.assertNotIn("testbed_legacy_ssh", outcome.as_dict().get("access") or {})

    def test_hardening_options_are_not_legacy(self):
        # Round 3: a `-` setting takes algorithms away; `^`/`+` of modern ones is no legacy either.
        for options in ("-o HostKeyAlgorithms=-ssh-rsa", "-o Ciphers=-aes128-cbc,3des-cbc",
                        "-o HostKeyAlgorithms=^ssh-ed25519", "-o KexAlgorithms=+curve25519-sha256"):
            with self.subTest(options=options):
                self.assertEqual(collector.legacy_ssh_options(options), (options, []))
                device = self.device("sw-1#\n", connection={"protocol": "ssh", "ip": ADDRESS, "ssh_options": options})
                outcome = self.collect(device, allow_legacy_ssh=False, no_legacy_ssh=True)
                self.assertIn(options.split("=", 1)[1], str(device.steps[0]["ssh_options"]))
                self.assertNotIn("testbed_legacy_ssh_removed", outcome.as_dict())

    def test_a_modern_option_stays(self):
        options = "-o Ciphers=aes256-gcm@openssh.com -o ConnectTimeout=5"
        device = self.device("sw-1#\n", connection={"protocol": "ssh", "ip": ADDRESS, "ssh_options": options})
        self.collect(device, allow_legacy_ssh=False, no_legacy_ssh=True)
        self.assertIn("aes256-gcm@openssh.com", str(device.steps[0]["ssh_options"]))

    def test_a_jump_hosts_options_and_a_hop_command(self):
        from types import SimpleNamespace
        hop = SimpleNamespace(name="jumphost", connections={"cli": {
            "protocol": "ssh", "ip": "192.0.2.9", "ssh_options": "-o KexAlgorithms=+diffie-hellman-group1-sha1",
        }})
        device = self.device("sw-1#\n", connection={"protocol": "ssh", "ip": ADDRESS, "proxy": "jumphost"})
        device.testbed = SimpleNamespace(devices={"jumphost": hop, device.name: device}, custom={})
        outcome = self.collect(device, allow_legacy_ssh=False, no_legacy_ssh=True)
        self.assertNotIn("ssh_options", hop.connections["cli"])
        self.assertIn("diffie-hellman-group1-sha1", outcome.as_dict()["testbed_legacy_ssh_removed"])
        command = [{"device": "jumphost", "command": f"ssh -o KexAlgorithms=+diffie-hellman-group1-sha1 {ADDRESS}"}]
        device = self.device("sw-1#\n", connection={"protocol": "ssh", "ip": ADDRESS, "proxy": command})
        outcome = self.collect(device, allow_legacy_ssh=False, no_legacy_ssh=True)
        self.assertEqual(device.steps, [])
        self.assertIn("names legacy SSH algorithms", outcome.error)


class AShortKeyUnderNoLegacySshIsNeverSentToTelnet(LadderTestCase):
    """Round 3: the relay failing before a password, for a short RSA key, ended in telnet under --no-legacy-ssh."""

    def test_the_relay_unusable_or_failed_then_no_telnet(self):
        from tests.test_collector_enable import SHORT_HOST_KEY
        for relayed in (False, True):
            with self.subTest(relayed=relayed):
                device = self.device(SHORT_HOST_KEY, SHORT_HOST_KEY, "sw-1#\n",
                                     errors=[CONNECT_FAILED, CONNECT_FAILED, None])
                if relayed:
                    self.relay(device)
                outcome = self.collect(device, allow_legacy_ssh=False, no_legacy_ssh=True)
                self.assertFalse(outcome.connected)
                self.assertNotIn("telnet", [step["protocol"] for step in device.steps])
                self.patched["port_answers"].assert_not_called()


class NoTelnetAcceptsOnlyAPlainSshCommand(LadderTestCase):
    """--no-telnet is deny-by-default: a literal command is accepted only as `ssh [options] host`."""

    PLAIN = (
        "ssh -l nc r1", "ssh -l admin rsh", "ssh -p 23 host", "ssh -o Port=22 host", "ssh admin@2001:db8::23",
        "/usr/bin/ssh -i key -o 'ConnectTimeout 5' -vv 192.0.2.12", "ssh -oUser=netops 192.0.2.12",
    )
    NOT_PLAIN = EverySpellingOfTelnetIsTelnet.CLEAR + (
        "ssh -W 127.0.0.6:23 bastion", "ssh -J bastion 192.0.2.12", "ssh -o ProxyJump=bastion 192.0.2.12",
        "ssh -o ProxyCommand='nc %h %p' 192.0.2.12", "ssh -o RemoteCommand='telnet x' 192.0.2.12",
        "ssh -o LocalCommand=id 192.0.2.12", "ssh -o PermitLocalCommand=yes 192.0.2.12", "ssh -F cfg 192.0.2.12",
        "ssh -t bastion uptime", "sshpass -p x ssh 192.0.2.12", "ssh 'unbalanced", "ssh",
    )

    def test_the_plain_forms_are_accepted(self):
        for command in self.PLAIN:
            with self.subTest(command=command):
                self.assertTrue(collector.plain_ssh_command(command))

    def test_everything_else_is_refused_with_nothing_sent(self):
        for command in self.NOT_PLAIN:
            with self.subTest(command=command):
                self.assertFalse(collector.plain_ssh_command(command))
                device = self.device("sw-1#\n", connection={"command": command})
                outcome = self.collect(device, no_telnet=True)
                self.assertEqual(device.commands, [])
                self.assertEqual(outcome.failure_cause, collector.CAUSE_TELNET_OFF)
                self.assertIn("only a plain `ssh [options] host` command is accepted", outcome.error)

    def test_the_same_allowlist_holds_for_ssh_options(self):
        for options in ("-o RemoteCommand='telnet x'", "-o LocalCommand=id", "-o ProxyCommand='nc %h %p'",
                        "-J bastion", "-W 192.0.2.1:23", "-F cfg", "-o ProxyJump=bastion"):
            with self.subTest(options=options):
                device = self.device("sw-1#\n", connection={"protocol": "ssh", "ip": ADDRESS, "ssh_options": options})
                outcome = self.collect(device, no_telnet=True)
                self.assertEqual(device.commands, [])
                self.assertEqual(outcome.failure_cause, collector.CAUSE_TELNET_OFF)
        device = self.device("sw-1#\n", connection={
            "protocol": "ssh", "ip": ADDRESS, "ssh_options": "-o ConnectTimeout=5 -o StrictHostKeyChecking=yes",
        })
        self.assertTrue(self.collect(device, no_telnet=True).connected)

    def test_a_hops_command_is_held_to_it_too(self):
        device = self.device("sw-1#\n", connection={
            "protocol": "ssh", "ip": ADDRESS, "proxy": [{"device": "jh", "command": f"ssh -t jh 'telnet {ADDRESS}'"}],
        })
        outcome = self.collect(device, no_telnet=True)
        self.assertEqual(outcome.failure_cause, collector.CAUSE_TELNET_OFF)

    def test_without_the_flag_nothing_changes(self):
        device = self.device("sw-1#\n", connection={"command": "ssh -o ProxyCommand='nc %h %p' 192.0.2.12"})
        self.assertTrue(self.collect(device).connected)


class NoTelnetHoldsEveryFieldOfTheSpawnLine(LadderTestCase):
    """Round 5: unicon joins protocol, host, port and username into the line it spawns; each is held to plain ssh."""

    def refused(self, connection=None, credentials=None, testbed=None):
        kwargs = {}
        if credentials is not None:
            kwargs["credentials"] = credentials
        device = self.device("sw-1#\n", connection=connection or {"protocol": "ssh", "ip": ADDRESS},
                             testbed=testbed, **kwargs)
        outcome = self.collect(device, no_telnet=True)
        self.assertEqual(device.commands, [])
        self.assertEqual(outcome.failure_cause, collector.CAUSE_TELNET_OFF, outcome.error)
        return outcome

    def test_fields_that_carry_options(self):
        for connection in (
            {"protocol": "ssh", "ip": ADDRESS, "port": "22 -W 127.0.0.6:23"},
            {"protocol": "ssh", "ip": "127.0.0.7 -W 127.0.0.6:23"},
            {"protocol": "ssh", "host": "127.0.0.7 -W 127.0.0.6:23"},
            {"protocol": "ssh -W 127.0.0.6:23", "ip": ADDRESS},
            {"protocol": "telnet ", "ip": ADDRESS},
            {"protocol": "nc", "ip": ADDRESS},
            {"protocol": "sh -c 'telnet 127.0.0.6 23'", "ip": ADDRESS},
            {"protocol": "ssh", "ip": ADDRESS, "port": 70000},
            {"protocol": "ssh", "ip": ADDRESS, "port": True},
        ):
            with self.subTest(connection=connection):
                self.refused(connection)

    def test_usernames_that_carry_options(self):
        for username in ("netops -W 127.0.0.6:23", "netops -oRemoteCommand='telnet 127.0.0.6' -t", "-oProxyCommand=x"):
            with self.subTest(username=username):
                self.refused(credentials={"default": {"username": username, "password": "login-secret"}})

    def test_a_jump_hosts_fields_and_its_own_chain(self):
        # A jump host's own `proxy:` is not followed by unicon (round 8,
        # probed: it spawns the jump host from here), so it is not walked;
        # the jump host's own fields are.
        from types import SimpleNamespace
        for hop_connection in (
            {"protocol": "ssh", "ip": "192.0.2.9", "port": "22 -W 127.0.0.6:23"},
            {"protocol": "ssh", "ip": "192.0.2.9", "ssh_options": "-W 127.0.0.6:23",
             "proxy": [{"device": "j1", "command": "ssh 127.0.0.5"}]},
        ):
            with self.subTest(hop=hop_connection):
                hop = SimpleNamespace(name="jumphost", connections={"cli": hop_connection}, credentials={})
                j1 = SimpleNamespace(name="j1", connections={"cli": {"protocol": "ssh", "ip": "127.0.0.5"}}, credentials={})
                testbed = SimpleNamespace(devices={"jumphost": hop, "j1": j1}, custom={})
                self.refused({"protocol": "ssh", "ip": ADDRESS, "proxy": "jumphost"}, testbed=testbed)

    def test_hop_commands_with_shell_syntax(self):
        for command in ("ssh 127.0.0.8${IFS}-W${IFS}127.0.0.6:23", "ssh -q 127.0.0.9;telnet${IFS}127.0.0.6${IFS}2001",
                        "ssh 127.0.0.9$(telnet${IFS}127.0.0.6>/dev/tty)", "ssh -q 127.0.0.9||nc${IFS}127.0.0.6${IFS}23",
                        "ssh 'a;b'", "ssh `id`"):
            with self.subTest(command=command):
                self.assertFalse(collector.plain_ssh_command(command))
                self.refused({"protocol": "ssh", "ip": ADDRESS, "proxy": [{"device": "jh", "command": command}]})

    def test_a_proxy_entry_that_names_a_via_is_refused(self):
        self.refused({"protocol": "ssh", "ip": ADDRESS, "proxy": [{"device": "jump", "via": "a"}]})

    def test_the_round_5_allowances(self):
        for command in ("ssh -qC host", "ssh -4C host", "ssh -t host", "ssh -tt host", "ssh -c aes256-ctr host",
                        "ssh -m hmac-sha2-256 host", "ssh host -p 2222", "ssh -o GSSAPIAuthentication=no host",
                        "ssh -o PubkeyAuthentication=no -o ConnectionAttempts=2 -o TCPKeepAlive=yes host",
                        "ssh -o ControlMaster=no -o ControlPath=/tmp/c -o ControlPersist=no host",
                        "ssh -l rlogin r1", "ssh -l telnet x", "ssh -o 'Port 23' host"):
            with self.subTest(command=command):
                self.assertTrue(collector.plain_ssh_command(command))
                device = self.device("sw-1#\n", connection={"command": command})
                outcome = self.collect(device, no_telnet=True)
                self.assertNotEqual(outcome.failure_cause, collector.CAUSE_TELNET_OFF, outcome.error)

    def test_an_unused_console_command_beside_a_decided_connection(self):
        device = self.device("sw-1#\n", connection={"protocol": "ssh", "ip": ADDRESS})
        device.connections["console"] = {"command": "telnet 192.0.2.250 2001"}
        device.connections["defaults"] = {"via": "cli"}
        outcome = self.collect(device, no_telnet=True)
        self.assertNotEqual(outcome.failure_cause, collector.CAUSE_TELNET_OFF, outcome.error)


class NoTelnetRound6(LadderTestCase):
    """Round 6: control characters, every username unicon may choose, sshtunnel, a leading dash, CLI only."""

    refused = NoTelnetHoldsEveryFieldOfTheSpawnLine.refused

    def test_a_control_character_in_a_command(self):
        for command in ("ssh -l\ntelnet 127.0.0.6", "ssh -i\rtelnet 127.0.0.6", "ssh\x00 host", "ssh host\x7f"):
            with self.subTest(command=command):
                self.assertFalse(collector.plain_ssh_command(command))
                self.refused({"command": command})
                self.refused({"protocol": "ssh", "ip": ADDRESS, "proxy": [{"device": "jh", "command": command}]})
        self.assertFalse(collector.plain_ssh_options("-o ConnectTimeout=5\n-o RemoteCommand=x"))

    def test_every_username_unicon_may_choose(self):
        from types import SimpleNamespace
        bad = "x;telnet${IFS}127.0.0.6;:"
        self.refused({"protocol": "ssh", "ip": ADDRESS, "credentials": {"default": {"username": bad}}})
        self.refused({"protocol": "ssh", "ip": ADDRESS, "credentials": {"default": {"username": "netops -W 127.0.0.6:23"}}})
        device = self.device("sw-1#\n")
        device.tacacs = {"username": "netops\ntelnet x"}
        outcome = self.collect(device, no_telnet=True)
        self.assertEqual(outcome.failure_cause, collector.CAUSE_TELNET_OFF)
        device = self.device("sw-1#\n", testbed=SimpleNamespace(devices={}, custom={}, tacacs={"username": "-oX=y"}))
        outcome = self.collect(device, no_telnet=True)
        self.assertEqual(outcome.failure_cause, collector.CAUSE_TELNET_OFF)

    def test_an_sshtunnel_is_refused(self):
        self.refused({"protocol": "ssh", "ip": ADDRESS, "sshtunnel": {"host": "jump"}})

    def test_a_host_or_ip_that_starts_with_a_dash(self):
        for connection in ({"protocol": "ssh", "host": "-W127.0.0.6:23"}, {"protocol": "ssh", "ip": "-oProxyCommand"}):
            with self.subTest(connection=connection):
                self.refused(connection)

    def test_a_netconf_or_rest_connection_beside_a_and_b_is_not_refused(self):
        device = self.device("sw-1#\n", connection={"protocol": "ssh", "ip": ADDRESS})
        device.connections = {
            "a": {"protocol": "ssh", "ip": ADDRESS}, "b": {"protocol": "ssh", "ip": "192.0.2.13"},
            "netconf": {"class": "yang.connector.Netconf", "protocol": "netconf", "ip": ADDRESS, "port": 830},
            "rest": {"class": "rest.connector.Rest", "protocol": "https", "ip": ADDRESS},
        }
        outcome = self.collect(device, no_telnet=True)
        self.assertNotEqual(outcome.failure_cause, collector.CAUSE_TELNET_OFF, outcome.error)

    def test_the_optional_allowances(self):
        for command in ("ssh -o ForwardAgent=no -o RequestTTY=yes -o HashKnownHosts=yes host",
                        "ssh -o EscapeChar=none -o AddKeysToAgent=no host", "ssh -n -N -y host", "ssh -e none host"):
            with self.subTest(command=command):
                self.assertTrue(collector.plain_ssh_command(command))


class NoTelnetRound7(LadderTestCase):
    """Round 7: a connection's class never exempts it; a servers: proxy; pyATS's default tacacs name."""

    refused = NoTelnetHoldsEveryFieldOfTheSpawnLine.refused

    def test_no_class_exempts_a_connection(self):
        for b in (
            {"class": "rest.connector.Rest", "protocol": "telnet", "ip": "127.0.0.6"},
            {"class": "unicon.plugins.iosxe.IosXESingleRpConnection", "protocol": "telnet", "ip": "127.0.0.6"},
            {"class": "yang.connector.Netconf", "protocol": "ssh", "ip": ADDRESS, "ssh_options": "-W 127.0.0.6:23"},
            {"class": object, "protocol": "nc", "ip": "127.0.0.6"},
        ):
            with self.subTest(b=b):
                device = self.device("sw-1#\n")
                device.connections = {"a": {"protocol": "ssh", "ip": ADDRESS}, "b": b}
                outcome = self.collect(device, no_telnet=True)
                self.assertEqual(outcome.failure_cause, collector.CAUSE_TELNET_OFF, outcome.error)

    def test_ha_members_named_by_the_defaults(self):
        # Round 8: with a `cli` the run passes via=cli, and unicon spawns that
        # one only (probed); the list decides where nothing else does.
        for extra, refused in (({}, True), ({"cli": {"protocol": "ssh", "ip": ADDRESS}}, False)):
            with self.subTest(extra=extra):
                device = self.device("sw-1#\n")
                device.connections = {
                    "defaults": {"connections": ["p", "q"]}, **extra,
                    "p": {"protocol": "ssh", "ip": ADDRESS}, "q": {"protocol": "telnet", "ip": "127.0.0.6"},
                }
                outcome = self.collect(device, no_telnet=True)
                self.assertEqual(outcome.failure_cause == collector.CAUSE_TELNET_OFF, refused, outcome.error)

    def test_a_jump_hosts_every_connection_whatever_its_class(self):
        from types import SimpleNamespace
        hop = SimpleNamespace(name="jumphost", credentials={}, connections={
            "cli": {"class": "rest.connector.Rest", "protocol": "ssh", "ip": "192.0.2.9", "ssh_options": "-W 127.0.0.6:23"},
        })
        testbed = SimpleNamespace(devices={"jumphost": hop}, custom={})
        self.refused({"protocol": "ssh", "ip": ADDRESS, "proxy": "jumphost"}, testbed=testbed)

    def test_an_api_block_is_set_aside(self):
        device = self.device("sw-1#\n")
        device.connections = {
            "a": {"protocol": "ssh", "ip": ADDRESS}, "b": {"protocol": "ssh", "ip": "192.0.2.13"},
            "netconf": {"class": "yang.connector.Netconf", "protocol": "netconf", "ip": ADDRESS, "port": 830},
            "rest": {"class": "rest.connector.Rest", "protocol": "https", "ip": ADDRESS},
        }
        outcome = self.collect(device, no_telnet=True)
        self.assertNotEqual(outcome.failure_cause, collector.CAUSE_TELNET_OFF, outcome.error)

    def test_a_servers_entry_as_a_proxy_is_refused_in_every_run(self):
        from types import SimpleNamespace
        testbed = SimpleNamespace(devices={}, custom={}, servers={"srv": {"address": "127.0.0.5"}})
        for flags in ({}, {"no_telnet": True}):
            with self.subTest(flags=flags):
                device = self.device("sw-1#\n", connection={"protocol": "ssh", "ip": ADDRESS, "proxy": "srv"},
                                     testbed=testbed)
                outcome = self.collect(device, **flags)
                self.assertEqual(device.commands, [])
                self.assertIn("write the jump host as a device in the testbed", outcome.error)

    def test_pyats_default_tacacs_name_is_not_read(self):
        import getpass
        from types import SimpleNamespace
        from unittest import mock
        with mock.patch.object(getpass, "getuser", return_value="CORP\\jdoe"):
            device = self.device("sw-1#\n", testbed=SimpleNamespace(devices={}, custom={}, tacacs={"username": "CORP\\jdoe"}))
            device.tacacs = {"username": "CORP\\jdoe"}
            outcome = self.collect(device, no_telnet=True)
        self.assertNotEqual(outcome.failure_cause, collector.CAUSE_TELNET_OFF, outcome.error)


class Round8Messages(LadderTestCase):
    """Round 8: pyATS's tacacs name where no credential names one; a proxy that names nothing."""

    def test_the_tacacs_name_is_read_where_no_credential_gives_a_username(self):
        import getpass
        from types import SimpleNamespace
        from unittest import mock
        with mock.patch.object(getpass, "getuser", return_value="CORP\\jdoe -W 127.0.0.6:23"):
            device = self.device(
                "sw-1#\n", credentials={"default": {"password": "login-secret"}},
                testbed=SimpleNamespace(devices={}, custom={}, tacacs={"username": "CORP\\jdoe -W 127.0.0.6:23"}),
            )
            outcome = self.collect(device, no_telnet=True)
        self.assertEqual(device.commands, [])
        self.assertEqual(outcome.failure_cause, collector.CAUSE_TELNET_OFF, outcome.error)

    def test_a_proxy_that_is_neither_a_device_nor_a_server(self):
        from types import SimpleNamespace
        testbed = SimpleNamespace(devices={}, custom={}, servers={"srv": {"address": "127.0.0.5"}})
        for proxy, said in (("jmp", "name a device of the testbed as its `proxy:`"),
                            ("srv", "write the jump host as a device in the testbed")):
            with self.subTest(proxy=proxy):
                device = self.device("sw-1#\n", connection={"protocol": "ssh", "ip": ADDRESS, "proxy": proxy},
                                     testbed=testbed)
                outcome = self.collect(device)
                self.assertEqual(device.commands, [])
                self.assertIn(said, outcome.error)
                self.assertEqual("(a `servers:` entry)" in outcome.error, proxy == "srv")


class AHostKeyThatDoesNotSignIsNoWayToTelnet(LadderTestCase):
    """A host key whose signature does not verify is refused like a changed key: no relay, no telnet.

    It may be an old image's bug, or somebody in the way who holds the public
    key and not the private one. Under any flags, with TCP/23 answering.
    """

    def dialogs(self):
        return [
            f"ssh_dispatch_run_fatal: Connection to {ADDRESS} port 22: incorrect signature\n",
            f"ssh_rsa_verify: RSA_verify failed: error:00000000\nssh_dispatch_run_fatal: Connection to {ADDRESS} port 22: incorrect signature\n",
            f"key_verify failed for server_host_key\nssh_dispatch_run_fatal: Connection to {ADDRESS} port 22: error in libcrypto\n",
        ]

    def test_neither_the_relay_nor_telnet_is_tried(self):
        for dialog in self.dialogs():
            for flags in ({}, {"allow_legacy_ssh": False, "no_legacy_ssh": True}, {"no_telnet": True}):
                with self.subTest(dialog=dialog, flags=flags):
                    device = self.device(dialog, "sw-1#\n", errors=[CONNECT_FAILED, None])
                    self.relay(device)
                    self.patched["port_answers"].return_value = True
                    outcome = self.collect(device, **flags)
                    self.assertFalse(outcome.connected)
                    self.assertEqual(len(device.steps), 1, device.steps)
                    self.assertIsNone(outcome.ssh_client)
                    self.assertEqual(outcome.failure_cause, collector.CAUSE_HOST_KEY_CHANGED)
                    self.assertIn("did not sign the key exchange", outcome.error)
                    self.patched["port_answers"].assert_not_called()
                    self.patched["port_answers"].reset_mock()

class APinnedAddressIsNeverDowngradedToTelnet(LadderTestCase):
    """An address with an SSH key pinned has spoken SSH: a closed or reset port is no way to telnet."""

    CLOSED = f"kex_exchange_identification: read: Connection reset by peer\nConnection reset by {ADDRESS} port 22\n"

    def pins(self, address=ADDRESS):
        path = self.root / "known_hosts"
        path.write_text(f"{address} ssh-ed25519 {ED25519_KEY}\n")
        return path

    def test_a_reset_ssh_port_on_a_pinned_address_is_not_sent_to_telnet(self):
        device = self.device(self.CLOSED, "sw-1#\n", errors=[CONNECT_FAILED, None])
        outcome = self.collect(device, known_hosts=self.pins())
        self.assertFalse(outcome.connected)
        self.assertNotIn("telnet", [step["protocol"] for step in device.steps])
        self.patched["port_answers"].assert_not_called()
        self.assertIn("SSH host key pinned", outcome.error)

    def test_an_address_with_no_pin_still_goes_to_telnet_as_documented(self):
        device = self.device(self.CLOSED, "sw-1#\n", errors=[CONNECT_FAILED, None])
        outcome = self.collect(device, known_hosts=self.pins("192.0.2.99"))
        self.assertEqual(outcome.protocol, "telnet")


@unittest.skipUnless(HAVE_UNICON, "unicon is not installed")
class AnUnusedTelnetEntryIsNeverOpened(unittest.TestCase):
    """End to end with unicon: a telnet entry beside the ssh connection gets no process and no byte."""

    def setUp(self):
        import socket
        import threading

        self.tmp = Path(tempfile.mkdtemp())
        self.accepted: list[bytes] = []
        self.sockets = []
        for _ in range(2):
            listener = socket.socket()
            listener.bind(("127.0.0.1", 0))
            listener.listen(5)
            listener.settimeout(0.2)
            self.sockets.append(listener)
        self.ssh, self.telnet = self.sockets
        self.stop = threading.Event()

        def watch_telnet():
            while not self.stop.is_set():
                try:
                    connection, _ = self.telnet.accept()
                except OSError:
                    continue
                connection.settimeout(1)
                try:
                    self.accepted.append(connection.recv(1024) or b"<connected>")
                except OSError:
                    self.accepted.append(b"<connected>")
                connection.close()

        def silent_ssh():
            held = []
            while not self.stop.is_set():
                try:
                    held.append(self.ssh.accept()[0])
                except OSError:
                    continue
            for connection in held:
                connection.close()

        self.threads = [threading.Thread(target=watch_telnet, daemon=True),
                        threading.Thread(target=silent_ssh, daemon=True)]
        for thread in self.threads:
            thread.start()
        self.addCleanup(self.close)

    def close(self):
        self.stop.set()
        for thread in self.threads:
            thread.join(2)
        for listener in self.sockets:
            listener.close()

    def test_no_telnet_process_and_nothing_on_the_telnet_port(self):
        spawned = self.run_with("")
        self.assertTrue(any(command.startswith("ssh") for command in spawned), spawned)
        self.assertFalse(any("telnet" in command for command in spawned), spawned)
        self.assertEqual(self.accepted, [])

    def test_a_port_field_that_carries_W_spawns_nothing(self):
        telnet_port = self.telnet.getsockname()[1]
        spawned = self.run_with("", cli=f'{{protocol: ssh, ip: 127.0.0.1, port: "22 -W 127.0.0.1:{telnet_port}"}}')
        self.assertEqual(spawned, [])
        self.assertEqual(self.accepted, [])

    def test_a_literal_ssh_W_to_port_23_spawns_nothing(self):
        # The review's round-4 case: `ssh -W <telnet port> bastion` forwards a
        # raw stream; under --no-telnet it is refused, and nothing reaches the port.
        telnet_port = self.telnet.getsockname()[1]
        spawned = self.run_with("", command=f"ssh -W 127.0.0.1:{telnet_port} 127.0.0.1")
        self.assertEqual(spawned, [])
        self.assertEqual(self.accepted, [])

    def test_defaults_that_name_the_telnet_entry_spawn_nothing(self):
        # The review's reproduction: 0.5.0 spawned `telnet 127.0.0.1 <port>`
        # and the fake server received the username and the password.
        spawned = self.run_with(", via: a")
        self.assertFalse(any("telnet" in command for command in spawned), spawned)
        self.assertEqual(self.accepted, [])

    def run_with(self, defaults: str, command: str = "", cli: str = "") -> list[str]:
        ssh_port = self.ssh.getsockname()[1]
        telnet_port = self.telnet.getsockname()[1]
        cli = cli or (f'{{command: "{command}"}}' if command else f"{{protocol: ssh, ip: 127.0.0.1, port: {ssh_port}}}")
        path = self.tmp / "testbed.yaml"
        path.write_text(textwrap.dedent(f"""
            testbed:
              name: lab
              credentials: {{default: {{username: netops, password: Secr3tPw}}}}
            devices:
              r1:
                os: iosxe
                type: router
                connections:
                  defaults: {{class: unicon.Unicon{defaults}}}
                  cli: {cli}
                  a: {{protocol: telnet, ip: 127.0.0.1, port: {telnet_port}}}
        """))
        spawned: list[str] = []
        from unicon.eal.backend import pty_backend
        real_init = pty_backend.Spawn.__init__

        def recording_init(spawn, command, *args, **kwargs):
            spawned.append(str(command))
            return real_init(spawn, command, *args, **kwargs)

        from unittest import mock
        with mock.patch.object(pty_backend.Spawn, "__init__", recording_init):
            collector.run_collect(
                path, base_dir=self.tmp / "snapshots", connect_timeout=3, host_keys="accept-new",
                allow_telnet=True, no_telnet=True,
            )
        return spawned


class UniconSpawnCase(unittest.TestCase):
    """End to end with unicon 26.10: a run whose spawned lines are recorded.

    unicon spawns `<protocol> <ip> <port>` for an API block it chose (an HA
    `b:`, a `defaults: connections:` member, a `cli`), and the jump host's
    line where the block has a `proxy:`; it opens a jump host from this
    machine whatever the jump host's own `proxy:` says. Nothing listens on
    the 127.0.0.0/8 addresses used, but one port, which records any byte.
    """

    def setUp(self):
        import socket
        import threading

        self.tmp = Path(tempfile.mkdtemp())
        self.accepted: list[bytes] = []
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(5)
        self.listener.settimeout(0.2)
        self.port = self.listener.getsockname()[1]
        self.stop = threading.Event()

        def watch():
            while not self.stop.is_set():
                try:
                    connection, _ = self.listener.accept()
                except OSError:
                    continue
                connection.settimeout(1)
                try:
                    self.accepted.append(connection.recv(1024) or b"<connected>")
                except OSError:
                    self.accepted.append(b"<connected>")
                connection.close()

        self.thread = threading.Thread(target=watch, daemon=True)
        self.thread.start()
        self.addCleanup(self.close)

    def close(self):
        self.stop.set()
        self.thread.join(2)
        self.listener.close()

    def run_testbed(self, testbed_devices: dict, host_keys=None, **flags):
        from unittest import mock

        import yaml
        from unicon.eal.backend import pty_backend

        from netstate import hostkeys

        path = self.tmp / "testbed.yaml"
        path.write_text(yaml.safe_dump({
            "testbed": {"name": "lab", "credentials": {"default": {"username": "netops", "password": "Secr3tPw"}}},
            "devices": testbed_devices,
        }))
        spawned: list[str] = []
        real_init = pty_backend.Spawn.__init__

        def recording_init(spawn, command, *args, **kwargs):
            spawned.append(str(command))
            return real_init(spawn, command, *args, **kwargs)

        with mock.patch.object(pty_backend.Spawn, "__init__", recording_init):
            manifest = collector.run_collect(
                path, base_dir=self.tmp / "snapshots", connect_timeout=3,
                host_keys=host_keys or hostkeys.ACCEPT_NEW, **flags,
            )
        results = {
            name: types.SimpleNamespace(failure_cause=entry.get("failure_cause"), error=str(entry.get("error") or ""))
            for name, entry in manifest["devices"].items()
        }
        return spawned, results

    @staticmethod
    def router(**connections) -> dict:
        return {"os": "iosxe", "type": "router", "connections": connections}

    @staticmethod
    def linux(**connections) -> dict:
        return {"os": "linux", "type": "linux", "connections": connections}

    def jw(self) -> dict:
        return {
            "os": "linux", "type": "linux",
            "credentials": {"default": {"username": "jwuser", "password": "JwSecret44"}},
            "connections": {"cli": {"protocol": "ssh", "ip": "127.0.0.5", "ssh_options": f"-W 127.0.0.1:{self.port}"}},
        }



@unittest.skipUnless(HAVE_UNICON, "needs unicon")
class Round8WhatUniconSpawns(UniconSpawnCase):
    """Round 8: an API block unicon chooses, a jump host's own proxy, `host:`, a misspelt protocol."""

    def test_an_api_block_unicon_chooses_is_held_to_the_rule(self):
        netconf = {"protocol": "netconf", "ip": "127.0.0.6", "port": 23, "proxy": "jw"}
        a = {"protocol": "ssh", "ip": "127.0.0.4"}
        for connections in (
            {"a": a, "b": netconf},
            {"defaults": {"connections": ["a", "b"]}, "a": a, "b": netconf},
            {"cli": netconf},
            {"a": a, "b": {**netconf, "proxy": [
                {"device": "jw", "command": f"ssh -W 127.0.0.1:{self.port} 127.0.0.8"}]}},
        ):
            with self.subTest(connections=connections):
                self.accepted.clear()
                spawned, results = self.run_testbed(
                    {"r1": self.router(**connections), "jw": self.jw()}, no_telnet=True, allow_telnet=False,
                )
                self.assertEqual(spawned, [])
                self.assertEqual(self.accepted, [])
                self.assertEqual(results["r1"].failure_cause, collector.CAUSE_TELNET_OFF, results["r1"].error)

    def test_api_blocks_unicon_does_not_choose_stay_accepted(self):
        # A3: a and b over ssh, a netconf and a rest block beside them.
        spawned, results = self.run_testbed({"r1": self.router(
            a={"protocol": "ssh", "ip": "127.0.0.2"}, b={"protocol": "ssh", "ip": "127.0.0.3"},
            netconf={"protocol": "netconf", "ip": "127.0.0.2", "port": 830},
            rest={"protocol": "https", "ip": "127.0.0.2"},
        )}, no_telnet=True, allow_telnet=False)
        self.assertNotEqual(results["r1"].failure_cause, collector.CAUSE_TELNET_OFF, results["r1"].error)
        self.assertTrue(spawned)
        self.assertTrue(all(line.startswith("ssh") for line in spawned), spawned)

    def hop_line(self, spawned: list[str], address: str) -> str:
        lines = [line for line in spawned if address in line]
        self.assertTrue(lines, spawned)
        return lines[0]

    def assert_pinned(self, line: str):
        self.assertIn("StrictHostKeyChecking=yes", line)
        self.assertIn("UserKnownHostsFile=", line)
        self.assertIn("GlobalKnownHostsFile=/dev/null", line)

    def test_a_jump_host_with_a_proxy_of_its_own_is_pinned(self):
        from netstate import hostkeys
        for policy in (hostkeys.ACCEPT_NEW, hostkeys.STRICT):
            with self.subTest(host_keys=policy):
                spawned, _results = self.run_testbed({
                    "r1": self.router(cli={"protocol": "ssh", "ip": "127.0.0.6", "proxy": "j1"}),
                    "j1": self.linux(cli={"protocol": "ssh", "ip": "127.0.0.8", "proxy": "j2"}),
                    "j2": self.linux(cli={"protocol": "ssh", "ip": "127.0.0.9"}),
                }, host_keys=policy)
                self.assert_pinned(self.hop_line(spawned, "127.0.0.8"))
                self.assertFalse(any("127.0.0.9" in line for line in spawned), spawned)

    def test_a_host_field_is_pinned_like_an_ip(self):
        from netstate import hostkeys
        for policy in (hostkeys.ACCEPT_NEW, hostkeys.STRICT):
            with self.subTest(host_keys=policy):
                spawned, _results = self.run_testbed({
                    "r1": self.router(cli={"protocol": "ssh", "host": "127.0.0.6", "proxy": "jh"}),
                    "r2": self.router(cli={"protocol": "ssh", "host": "127.0.0.7"}),
                    "jh": self.linux(cli={"protocol": "ssh", "host": "127.0.0.8"}),
                }, host_keys=policy)
                self.assert_pinned(self.hop_line(spawned, "127.0.0.8"))
                self.assert_pinned(self.hop_line(spawned, "127.0.0.7"))

    def test_a_protocol_written_otherwise_is_refused_in_every_run(self):
        from netstate import hostkeys
        for policy in (hostkeys.ACCEPT_NEW, hostkeys.STRICT):
            for protocol in ("ssh ", "SSH", "Telnet"):
                with self.subTest(host_keys=policy, protocol=protocol):
                    spawned, results = self.run_testbed({
                        "r1": self.router(cli={"protocol": protocol, "ip": "127.0.0.6"}),
                        "r2": self.router(cli={"protocol": "ssh", "ip": "127.0.0.7", "proxy": "jh"}),
                        "jh": self.linux(cli={"protocol": protocol, "ip": "127.0.0.8"}),
                    }, host_keys=policy)
                    self.assertEqual(spawned, [])
                    for name in ("r1", "r2"):
                        self.assertEqual(results[name].failure_cause, collector.CAUSE_TESTBED, results[name].error)
                        self.assertIn("write `protocol:", results[name].error)

    def test_an_unused_telnet_entry_on_a_jump_host_refuses_either_way(self):
        # Round 8 let a jump host's `defaults: via:` keep an unused telnet
        # command out; round 9's gate holds every connection on the path.
        spawned, results = self.run_testbed({
            "r1": self.router(cli={"protocol": "ssh", "ip": "127.0.0.6", "proxy": "jh"}),
            "jh": self.linux(defaults={"via": "a"}, a={"protocol": "ssh", "ip": "127.0.0.8"},
                             cli={"command": f"telnet 127.0.0.1 {self.port}"}),
        }, no_telnet=True, allow_telnet=False)
        # Round 9: refused all the same; every connection on the path must
        # pass, used or not.
        self.assertEqual(results["r1"].failure_cause, collector.CAUSE_TELNET_OFF, results["r1"].error)
        self.assertEqual(spawned, [])
        self.assertEqual(self.accepted, [])
        # Without the via, unicon takes `a:` before `cli` for a jump host.
        spawned, results = self.run_testbed({
            "r1": self.router(cli={"protocol": "ssh", "ip": "127.0.0.6", "proxy": "jh"}),
            "jh": self.linux(a={"protocol": "telnet", "ip": "127.0.0.1", "port": self.port},
                             cli={"protocol": "ssh", "ip": "127.0.0.8"}),
        }, no_telnet=True, allow_telnet=False)
        self.assertEqual(spawned, [])
        self.assertEqual(self.accepted, [])
        self.assertEqual(results["r1"].failure_cause, collector.CAUSE_TELNET_OFF, results["r1"].error)

    def test_a_jump_host_collected_in_the_same_run_through_its_own_proxy_is_refused(self):
        _spawned, results = self.run_testbed({
            "r1": self.router(cli={"protocol": "ssh", "ip": "127.0.0.6", "proxy": "j1"}),
            "j1": self.router(cli={"protocol": "ssh", "ip": "127.0.0.8", "proxy": "j2"}),
            "j2": self.linux(cli={"protocol": "ssh", "ip": "127.0.0.9"}),
        }, devices=["r1", "j1"])
        self.assertEqual(results["j1"].failure_cause, collector.CAUSE_JUMP_HOST_COLLECTED, results["j1"].error)
        self.assertIn("also the jump host of r1", results["j1"].error)
        self.assertIn("collect --devices j1", results["j1"].error)


@unittest.skipUnless(HAVE_UNICON, "needs unicon")
class Round9EveryConnectionOnThePath(UniconSpawnCase):
    """Round 9: under --no-telnet the gate holds every connection on the path, and models no choice.

    Round 8's model of unicon's choice missed two ways (any two of `a:` to
    `d:` are a pair, all four on a stack; a jump host's own proxy command is
    spawned from here), and each was a password sent to a telnet port.
    """

    hop_line = Round8WhatUniconSpawns.hop_line
    assert_pinned = Round8WhatUniconSpawns.assert_pinned

    def router(self, chassis: str | None = None, os_name: str = "iosxe", **connections) -> dict:
        block = {"os": os_name, "type": "router", "connections": connections}
        if chassis:
            block["chassis_type"] = chassis
        return block

    def telnet(self) -> dict:
        return {"protocol": "telnet", "ip": "127.0.0.1", "port": self.port}

    def refused(self, testbed_devices: dict, name: str = "r1"):
        self.accepted.clear()
        spawned, results = self.run_testbed(testbed_devices, no_telnet=True, allow_telnet=False)
        self.assertEqual(spawned, [])
        self.assertEqual(self.accepted, [])
        self.assertEqual(results[name].failure_cause, collector.CAUSE_TELNET_OFF, results[name].error)

    def shapes(self):
        ssh = {"protocol": "ssh", "ip": "127.0.0.4"}
        return (
            ("a+c", None, {"a": ssh, "c": self.telnet()}),
            ("a+d", None, {"a": ssh, "d": self.telnet()}),
            ("b+c", None, {"b": ssh, "c": self.telnet()}),
            ("stack", "stack", {"a": ssh, "b": {**ssh, "ip": "127.0.0.3"}, "c": self.telnet()}),
            ("quad", "quad", {"a": ssh, "b": {**ssh, "ip": "127.0.0.3"}, "c": {**ssh, "ip": "127.0.0.2"},
                              "d": self.telnet()}),
        )

    def test_route_processor_shapes_on_a_device(self):
        for os_name in ("iosxe", "nxos", "iosxr", "junos"):
            for label, chassis, connections in self.shapes():
                with self.subTest(shape=label, os=os_name):
                    self.refused({"r1": self.router(chassis, os_name, **connections)})

    def test_route_processor_shapes_on_a_jump_host(self):
        for label, chassis, connections in self.shapes():
            with self.subTest(shape=label):
                jump = self.linux(**connections)
                if chassis:
                    jump["chassis_type"] = chassis
                self.refused({"r1": self.router(cli={"protocol": "ssh", "ip": "127.0.0.6", "proxy": "jh"}),
                              "jh": jump})

    def jump_with_own_proxy(self, proxy) -> dict:
        return {
            "r1": self.router(cli={"protocol": "ssh", "ip": "127.0.0.6", "proxy": "jw"}),
            "jw": {"os": "linux", "type": "linux",
                   "credentials": {"default": {"username": "jwuser", "password": "JumpSecret99"}},
                   "connections": {"cli": {"protocol": "ssh", "ip": "127.0.0.5", "proxy": proxy}}},
            "j2": self.linux(cli={"protocol": "ssh", "ip": "127.0.0.9", "proxy": "j3"}),
            "j3": self.linux(cli={"protocol": "ssh", "ip": "127.0.0.10",
                                  "proxy": [{"device": "j4", "command": f"ssh -W 127.0.0.1:{self.port} 127.0.0.11"}]}),
            "j4": self.linux(cli={"protocol": "ssh", "ip": "127.0.0.12"}),
        }

    def test_a_jump_hosts_own_proxy_command(self):
        for label, proxy in (
            ("jp_dict_cmd_tel", {"device": "j2", "command": f"telnet 127.0.0.1 {self.port}"}),
            ("jp_list2_cmd", [{"device": "j2", "command": "ssh 127.0.0.9"},
                              {"device": "j3", "command": f"ssh -W 127.0.0.1:{self.port} 127.0.0.10"}]),
            ("h_chain_far_cmd", "j2"),
        ):
            with self.subTest(case=label):
                self.refused(self.jump_with_own_proxy(proxy))

    def test_api_blocks_beside_a_and_b_stay_accepted(self):
        spawned, results = self.run_testbed({"r1": self.router(
            a={"protocol": "ssh", "ip": "127.0.0.2"}, b={"protocol": "ssh", "ip": "127.0.0.3"},
            netconf={"protocol": "netconf", "ip": "127.0.0.2", "port": 830},
            rest={"protocol": "https", "ip": "127.0.0.2"},
        )}, no_telnet=True, allow_telnet=False)
        self.assertNotEqual(results["r1"].failure_cause, collector.CAUSE_TELNET_OFF, results["r1"].error)
        self.assertTrue(spawned)

    def test_a_plain_literal_command_and_a_jump_hosts_proxy_command_carry_the_pins(self):
        from netstate import hostkeys
        for policy in (hostkeys.ACCEPT_NEW, hostkeys.STRICT):
            for flags in ({}, {"no_telnet": True, "allow_telnet": False}):
                with self.subTest(host_keys=policy, flags=flags):
                    spawned, _results = self.run_testbed({
                        "r1": self.router(cli={"command": "ssh -p 2222 netops@127.0.0.7"}),
                        "r2": self.router(cli={"protocol": "ssh", "ip": "127.0.0.6", "proxy": "jw"}),
                        "jw": self.linux(cli={"protocol": "ssh", "ip": "127.0.0.5",
                                              "proxy": [{"device": "j2", "command": "ssh 127.0.0.10"}]}),
                        "j2": self.linux(cli={"protocol": "ssh", "ip": "127.0.0.9"}),
                    }, host_keys=policy, **flags)
                    self.assert_pinned(self.hop_line(spawned, "127.0.0.7"))
                    self.assert_pinned(self.hop_line(spawned, "127.0.0.10"))

    def test_a_literal_command_outside_the_policy_is_said(self):
        with self.assertLogs("netstate.collector", "WARNING") as logged:
            self.run_testbed({"r1": self.router(cli={"command": "sshpass-wrapper 127.0.0.7"})})
        self.assertTrue(any("not a plain ssh command" in line and "host-key policy" in line
                            for line in logged.output), logged.output)

    def test_a_protocol_that_is_not_ssh_or_telnet_exactly_is_refused(self):
        from netstate import hostkeys
        for protocol in ("ssh -v", "ssh -oStrictHostKeyChecking=no", "/usr/bin/ssh", "nc"):
            for policy, flags, cause in (
                (hostkeys.ACCEPT_NEW, {}, collector.CAUSE_TESTBED),
                (hostkeys.STRICT, {}, collector.CAUSE_TESTBED),
                (hostkeys.ACCEPT_NEW, {"no_telnet": True, "allow_telnet": False}, collector.CAUSE_TELNET_OFF),
            ):
                with self.subTest(protocol=protocol, host_keys=policy, flags=flags):
                    spawned, results = self.run_testbed({
                        "r1": self.router(cli={"protocol": protocol, "ip": "127.0.0.6"}),
                        "r2": self.router(cli={"protocol": "ssh", "ip": "127.0.0.7", "proxy": "jh"}),
                        "jh": self.linux(cli={"protocol": protocol, "ip": "127.0.0.8"}),
                    }, host_keys=policy, **flags)
                    self.assertEqual(spawned, [])
                    for name in ("r1", "r2"):
                        self.assertEqual(results[name].failure_cause, cause, results[name].error)


@unittest.skipUnless(HAVE_UNICON, "needs unicon")
class Round9AProxyLoopIsRefused(UniconSpawnCase):
    """Jump hosts that name each other as proxies: unicon followed the loop until the run died."""

    def test_a_loop_is_refused_in_every_run_with_nothing_spawned(self):
        for flags in ({}, {"no_telnet": True, "allow_telnet": False}):
            with self.subTest(flags=flags):
                spawned, results = self.run_testbed({
                    "r1": self.router(cli={"protocol": "ssh", "ip": "127.0.0.6", "proxy": "jw"}),
                    "jw": self.linux(cli={"protocol": "ssh", "ip": "127.0.0.5", "proxy": "j2"}),
                    "j2": self.linux(cli={"protocol": "ssh", "ip": "127.0.0.9", "proxy": "j3"}),
                    "j3": self.linux(cli={"protocol": "ssh", "ip": "127.0.0.10",
                                          "proxy": [{"device": "j2", "command": "ssh 127.0.0.11"}]}),
                }, **flags)
                self.assertEqual(spawned, [])
                self.assertEqual(results["r1"].failure_cause, collector.CAUSE_TESTBED, results["r1"].error)
                self.assertIn("j2 -> j3 -> j2", results["r1"].error)


class Round10(LadderTestCase):
    """Round 10: API block fields, the tacacs exemption, the pin repair, HA logs, the first port."""

    def test_an_api_blocks_address_and_port_are_held_to_the_field_rule(self):
        from types import SimpleNamespace
        for block in (
            {"protocol": "http", "host": "-a netops 127.0.0.6"},
            {"protocol": "https", "ip": "127.0.0.6", "port": "443 -a netops"},
            {"protocol": "netconf", "ip": "127.0.0.6 --auth x"},
        ):
            with self.subTest(block=block, where="device"):
                device = self.device("sw-1#\n")
                device.connections = {"a": {"protocol": "ssh", "ip": ADDRESS}, "b": block}
                outcome = self.collect(device, no_telnet=True)
                self.assertEqual(device.commands, [])
                self.assertEqual(outcome.failure_cause, collector.CAUSE_TELNET_OFF, outcome.error)
            with self.subTest(block=block, where="jump host"):
                hop = SimpleNamespace(name="jh", credentials={}, connections={
                    "cli": {"protocol": "ssh", "ip": "192.0.2.9"}, "rest": block})
                device = self.device("sw-1#\n", connection={"protocol": "ssh", "ip": ADDRESS, "proxy": "jh"},
                                     testbed=SimpleNamespace(devices={"jh": hop}, custom={}))
                outcome = self.collect(device, no_telnet=True)
                self.assertEqual(device.commands, [])
                self.assertEqual(outcome.failure_cause, collector.CAUSE_TELNET_OFF, outcome.error)
        # A well-formed API block beside a and b is still no reason to refuse.
        device = self.device("sw-1#\n")
        device.connections = {"a": {"protocol": "ssh", "ip": ADDRESS},
                              "rest": {"protocol": "https", "ip": ADDRESS, "port": 443}}
        outcome = self.collect(device, no_telnet=True)
        self.assertNotEqual(outcome.failure_cause, collector.CAUSE_TELNET_OFF, outcome.error)

    def tacacs_case(self, credentials: dict, connection: dict | None = None, testbed_credentials: dict | None = None,
                    local: str = "CORP\\jdoe -W 127.0.0.6:23"):
        import getpass
        from types import SimpleNamespace
        from unittest import mock
        testbed = SimpleNamespace(devices={}, custom={}, tacacs={"username": local},
                                  credentials=testbed_credentials or {})
        with mock.patch.object(getpass, "getuser", return_value=local):
            device = self.device("sw-1#\n", credentials=credentials, testbed=testbed,
                                 connection=connection or {"protocol": "ssh", "ip": ADDRESS})
            return device, self.collect(device, no_telnet=True)

    def test_the_tacacs_name_is_exempt_only_where_every_set_gives_a_username(self):
        user = {"username": "netops", "password": "login-secret"}
        nouser = {"password": "x"}
        for label, credentials, connection, shared in (
            ("logincreds_list_alt_first", {"default": user, "alt": nouser},
             {"protocol": "ssh", "ip": ADDRESS, "login_creds": ["alt", "default"]}, None),
            ("logincreds_args_alt", {"default": user, "alt": nouser},
             {"protocol": "ssh", "ip": ADDRESS, "arguments": {"login_creds": "alt"}}, None),
            ("tbdefault_user", {"default": nouser}, None, {"default": user}),
        ):
            # 0.5.2: with a local name that is a name too, so the refusal is the
            # exemption's, not the local name check's.
            for local in ("CORP\\jdoe -W 127.0.0.6:23", "CORP\\jdoe"):
                with self.subTest(case=label, local=local):
                    device, outcome = self.tacacs_case(credentials, connection, shared, local=local)
                    self.assertEqual(device.commands, [])
                    self.assertEqual(outcome.failure_cause, collector.CAUSE_TELNET_OFF, outcome.error)
        # A plain default username (and the enable set beside it): collected,
        # where the local name is a name (`CORP\jdoe`). 0.5.2: a local name
        # with a blank, a leading `-` or a control character is never exempt.
        device, outcome = self.tacacs_case({"default": user, "enable": {"password": "enable-secret"}},
                                           local="CORP\\jdoe")
        self.assertNotEqual(outcome.failure_cause, collector.CAUSE_TELNET_OFF, outcome.error)
        self.assertTrue(device.commands)
        device, outcome = self.tacacs_case({"default": user, "enable": {"password": "enable-secret"}})
        self.assertEqual(device.commands, [])
        self.assertEqual(outcome.failure_cause, collector.CAUSE_TELNET_OFF, outcome.error)

    def scanning(self):
        from unittest import mock

        from netstate import hostkeys
        from tests.test_access_policy import scanned
        return mock.patch.object(hostkeys, "scan", side_effect=lambda address, port, timeout: scanned(address, port))

    def test_the_first_login_behind_an_unpinned_jump_host_collects(self):
        # The jump host as `init` writes it; its key is new; the connection
        # that failed through it cannot be destroyed.
        from types import SimpleNamespace

        from netstate import hostkeys
        jump = SimpleNamespace(name="jump-host", credentials={}, connections={
            "cli": {"protocol": "ssh", "ip": "192.0.2.9", "port": 22}})
        unpinned = (
            "%UNICON-INFO: connection to jump-host\n"
            "No ED25519 host key is known for 192.0.2.9 and you have requested strict checking.\n"
            "Host key verification failed.\n"
        )
        device = self.device(unpinned, "pe-1#\n", errors=[CONNECT_FAILED, None],
                             connection={"protocol": "ssh", "ip": ADDRESS, "proxy": "jump-host"},
                             testbed=SimpleNamespace(devices={"jump-host": jump}, custom={}))
        device.destroy_error = AttributeError("'NoneType' object has no attribute 'disconnect'")
        device.connectionmgr = SimpleNamespace(connections={"cli": object()})
        pins = self.root / "known_hosts"
        with self.scanning():
            outcome = self.collect(device, host_keys=hostkeys.ACCEPT_NEW, known_hosts=pins)
        self.assertTrue(outcome.connected, outcome.error)
        self.assertTrue(hostkeys.is_pinned(pins, "192.0.2.9"))
        self.assertEqual(device.connectionmgr.connections, {})

    def test_an_ha_pairs_refusal_in_its_members_logs_is_pinned(self):
        from netstate import hostkeys
        from tests.test_access_policy import KEY_UNPINNED, SteppingDevice

        class HaDevice(type(self.device("x"))):
            def connect(self, **kwargs):
                logfile = kwargs.get("logfile")
                if logfile and self.member_dialogs:
                    import os
                    with open(f"{os.path.splitext(logfile)[0]}_a.log", "a", encoding="utf-8") as handle:
                        handle.write(self.member_dialogs.pop(0))
                # Past SteppingDevice, which reads a `cli` an HA pair has not.
                super(SteppingDevice, self).connect(**kwargs)

        device = self.device("", "pe-1#\n", errors=[CONNECT_FAILED, None])
        device.__class__ = HaDevice
        device.member_dialogs = [KEY_UNPINNED]
        device.connections = {"a": {"protocol": "ssh", "ip": ADDRESS}, "b": {"protocol": "ssh", "ip": "192.0.2.13"}}
        pins = self.root / "known_hosts"
        with self.scanning():
            outcome = self.collect(device, host_keys=hostkeys.ACCEPT_NEW, known_hosts=pins)
        self.assertTrue(hostkeys.is_pinned(pins, ADDRESS))
        self.assertTrue(outcome.connected, outcome.error)

    def test_the_first_port_and_no_uri(self):
        self.assertEqual(collector.plain_ssh_destination("ssh -p 2200 -o Port=2222 h1"), ("h1", 2200))
        self.assertEqual(collector.plain_ssh_destination("ssh -o Port=2222 -p 2200 h1"), ("h1", 2222))
        self.assertEqual(collector.plain_ssh_destination("ssh -p2200 -p 2222 h1"), ("h1", 2200))
        for command in ("ssh ssh://netops@h1:2222", "ssh -p 22 ssh://h1"):
            with self.subTest(command=command):
                self.assertFalse(collector.plain_ssh_command(command))
                self.assertIsNone(collector.plain_ssh_destination(command))

    def test_a_shared_literal_jump_host_is_not_said_overridden_twice(self):
        from types import SimpleNamespace

        from netstate import hostkeys
        hop = SimpleNamespace(name="jh", connections={"cli": {"command": "ssh -l netops 192.0.2.9"}})
        pins = self.root / "known_hosts"
        first = hostkeys.apply(hop, pins, hop=True, literal=collector.plain_ssh_destination)
        second = hostkeys.apply(hop, pins, hop=True, literal=collector.plain_ssh_destination)
        self.assertEqual((first, second), ([], []))
        self.assertEqual(hop.connections["cli"]["command"].count("StrictHostKeyChecking"), 1)


class Round11HaMemberLogs(LadderTestCase):
    """Round 11: an HA pair's route processors' own session logs, in clear since 0.5.0."""

    CONFIG = (
        "%UNICON-INFO: +++ initializing handle +++\n"
        "pe-1#show running-config\n"
        "snmp-server community Comm7unitySecret RO\n"
        "tacacs-server key 7 0822455D0A16544541\n"
        "username admin secret 9 $9$HaMemberSecretHash\n"
        "line vty 0 4\n password LinePassw0rd9\n"
        "pe-1#\n"
    )
    SECRETS = ("Comm7unitySecret", "0822455D0A16544541", "HaMemberSecretHash", "LinePassw0rd9", "login-secret")

    def ha_device(self, member_dialogs, errors=(None,)):
        from tests.test_access_policy import SteppingDevice

        class HaDevice(SteppingDevice):
            def connect(self, **kwargs):
                logfile = kwargs.get("logfile")
                if logfile and self.member_dialogs:
                    for member, text in self.member_dialogs.pop(0).items():
                        with open(collector.member_log_name(logfile, member), "a", encoding="utf-8") as handle:
                            handle.write(text)
                super(SteppingDevice, self).connect(**kwargs)

        device = self.device(*([""] * len(errors)), errors=list(errors))
        device.__class__ = HaDevice
        device.member_dialogs = list(member_dialogs)
        device.connections = {"a": {"protocol": "ssh", "ip": ADDRESS}, "b": {"protocol": "ssh", "ip": "192.0.2.13"}}
        return device

    def every_file(self, root: Path) -> list[Path]:
        return [path for path in root.rglob("*") if path.is_file()]

    def test_no_secret_is_left_in_any_file_of_the_snapshot(self):
        import os
        import stat
        device = self.ha_device([{"a": self.CONFIG + "Password: login-secret\n", "b": "standby\n"}])
        # The run passes the testbed's credentials as the secrets to replace.
        outcome = self.collect(device, secrets=("login-secret", "enable-secret"))
        self.assertTrue(outcome.connected, outcome.error)
        files = self.every_file(self.root)
        kept = [path for path in files if path.name.startswith("connect_")]
        self.assertTrue(kept, files)
        for path in files:
            text = path.read_text(encoding="utf-8", errors="replace")
            for secret in self.SECRETS:
                self.assertNotIn(secret, text, path)
        for path in kept:
            self.assertEqual(stat.S_IMODE(os.stat(path).st_mode) & 0o077, 0, path)
        self.assertFalse([path for path in files if path.name.endswith(("_a.log", "_b.log")) and
                          ".log_" in path.name], files)

    def test_the_sweep_cleans_what_0_5_0_left(self):
        snapshot = self.root / "snap"
        (snapshot / "pe-1").mkdir(parents=True)
        left = snapshot / "pe-1" / "connect.log_a.log"
        left.write_text(self.CONFIG)
        self.assertEqual(collector.sweep_snapshot_transcripts(snapshot), 1)
        self.assertFalse(left.exists())
        kept = (snapshot / "pe-1" / "connect_a.log").read_text()
        for secret in self.SECRETS[:4]:
            self.assertNotIn(secret, kept)

    def test_a_failed_pairs_bundle_carries_its_members_logins(self):
        import json
        import tarfile

        from netstate import bundle
        snapshot = self.root / "run"
        (snapshot / "pe-1").mkdir(parents=True)
        (snapshot / "pe-1" / "connect_a.log").write_text("ssh: connect to host 192.0.2.12 port 22: timed out\n")
        (snapshot / "pe-1" / "connect_b.log").write_text(
            "pe-1#\n%UNICON-INFO: executing command 'show running-config'\nsnmp-server community X RO\n")
        (snapshot / "manifest.json").write_text(json.dumps({"devices": {"pe-1": {
            "connected": False, "failure_cause": "timeout", "error": "connect failed: timed out",
        }}}))
        (snapshot / "collect.log").write_text("run\n")
        built = bundle.build_bundle(snapshot, output=self.root / "out.support.tar.gz", error_logs=self.root)
        with tarfile.open(built.path) as archive:
            members = [member for member in archive.getmembers() if member.isfile()]
            names = [member.name for member in members]
            joined = "".join(archive.extractfile(member).read().decode("utf-8", "replace") for member in members)
        self.assertTrue(any(name.endswith("pe-1/connect_a.log") for name in names), names)
        self.assertIn("timed out", joined)
        self.assertNotIn("snmp-server community X", joined)

    def test_both_members_unpinned_keys_are_pinned_before_the_one_retry(self):
        from unittest import mock

        from netstate import hostkeys
        from tests.test_access_policy import scanned
        unpinned = "No ED25519 host key is known for {} and you have requested strict checking.\nHost key verification failed.\n"
        device = self.ha_device(
            [{"a": unpinned.format(ADDRESS), "b": unpinned.format("192.0.2.13")}, {"a": "pe-1#\n", "b": "pe-1#\n"}],
            errors=(CONNECT_FAILED, None),
        )
        pins = self.root / "known_hosts"
        with mock.patch.object(hostkeys, "scan", side_effect=lambda address, port, timeout: scanned(address, port)):
            outcome = self.collect(device, host_keys=hostkeys.ACCEPT_NEW, known_hosts=pins)
        self.assertTrue(hostkeys.is_pinned(pins, ADDRESS))
        self.assertTrue(hostkeys.is_pinned(pins, "192.0.2.13"))
        self.assertTrue(outcome.connected, outcome.error)

    def test_a_console_pair_on_one_address_with_two_ports(self):
        from unittest import mock

        from netstate import hostkeys
        from tests.test_access_policy import scanned
        unpinned = "No ED25519 host key is known for [{}]:{} and you have requested strict checking.\n"
        device = self.ha_device(
            [{"a": unpinned.format(ADDRESS, 2001), "b": unpinned.format(ADDRESS, 2002)}, {"a": "pe-1#\n"}],
            errors=(CONNECT_FAILED, None),
        )
        device.connections = {"a": {"protocol": "ssh", "ip": ADDRESS, "port": 2001},
                              "b": {"protocol": "ssh", "ip": ADDRESS, "port": 2002}}
        pins = self.root / "known_hosts"
        with mock.patch.object(hostkeys, "scan", side_effect=lambda address, port, timeout: scanned(address, port)):
            self.collect(device, host_keys=hostkeys.ACCEPT_NEW, known_hosts=pins)
        self.assertTrue(hostkeys.is_pinned(pins, ADDRESS, 2001))
        self.assertTrue(hostkeys.is_pinned(pins, ADDRESS, 2002))


class TheReviewsTokenTable(LadderTestCase):
    """The review's table of 118 commands, verbatim but for its addresses (documentation range here).

    Under --no-telnet each is refused as a device's own command and as a jump
    host's own proxy-entry command, with nothing sent.
    """

    TAB = "\t"
    CLEAR = [
 "sh -c 'telnet x'", "ssh -t bastion 'telnet x'", 'ssh -t bastion "telnet 192.0.2.1"', "ssh -tt jump01 'telnet 192.0.2.1 23'",
 "ssh -t -o 'RemoteCommand telnet 192.0.2.1' bastion", "ssh -t b 'exec telnet x'", "ssh -t b 'socat - TCP:x:2001'",
 'ssh bastion;telnet 192.0.2.1', "script -qc 'telnet x' /dev/null",
 'ssh -t bastion "nc x 2001"', 'bash -lc "nc 192.0.2.1 2001"',
 "env nc 192.0.2.1 2001", "sudo nc 192.0.2.1 2001", "busybox nc 192.0.2.1 2001", "ssh -t bastion nc 192.0.2.1 2001",
 "socat - TCP:192.0.2.1:2003", "rlogin 192.0.2.1", "rsh 192.0.2.1", "krb5-telnet 192.0.2.1", "TELNET 192.0.2.1",
 'ssh -t -o "RemoteCommand=telnet 192.0.2.1" bastion',
 "ssh -t -o RemoteCommand=telnet\\ 192.0.2.1 bastion",
 "ssh -t -oRemoteCommand='telnet 192.0.2.1' bastion",
 "ssh -t -o RemoteCommand='telnet 192.0.2.1' bastion",
 "ssh -t -o remotecommand=\"nc 192.0.2.1 2001\" bastion",
 "ssh -t -o 'RemoteCommand=telnet 192.0.2.1' bastion",
 f"ssh -t -o 'RemoteCommand{TAB}telnet 192.0.2.1' bastion",
 "ssh -o PermitLocalCommand=yes -o 'LocalCommand=telnet 192.0.2.1' bastion",
 "ssh -o PermitLocalCommand=yes -o 'LocalCommand telnet 192.0.2.1' bastion",
 "ssh -t bastion '$(echo telnet) 192.0.2.1'", "ssh -t bastion '`echo telnet` 192.0.2.1'",
 "sh -c '$(command -v telnet) 192.0.2.1'", "sh -c 'T=telnet; $T 192.0.2.1'", "sh -c 'T=tel; ${T}net 192.0.2.1'",
 "sh -c 'eval telnet 192.0.2.1'", "sh -c \"eval 'telnet 192.0.2.1'\"", "sh -c '(telnet 192.0.2.1)'",
 "sh -c '{ telnet 192.0.2.1; }'", "sh -c 'telnet<<<x 192.0.2.1'", "sh -c 'cat <<<x | telnet 192.0.2.1'",
 "sh -c 'telnet 192.0.2.1</dev/null'", "sh -c 'echo hi\ntelnet 192.0.2.1'", "sh -c \"echo hi\ntelnet 192.0.2.1\"",
 f"sh -c 'telnet{TAB}192.0.2.1'", f"ssh -t bastion telnet{TAB}192.0.2.1", "sh -c 'tel\"\"net 192.0.2.1'",
 "sh -c 'exec 3<>/dev/tcp/192.0.2.1/23'", "sh -c 'cat < /dev/tcp/192.0.2.1/2001'",
 "ssh -t bastion 'xargs telnet <<< 192.0.2.1'", "sh -c 'x=1&&telnet 192.0.2.1'", "sh -c 'true||telnet 192.0.2.1'",
 "sh -c 'if true; then telnet 192.0.2.1; fi'", "sh -c 'for h in 192.0.2.1; do telnet $h; done'",
 "sh -c '!telnet 192.0.2.1'", "sh -c 'nohup telnet 192.0.2.1'", "sh -c 'telnet 192.0.2.1 &'",
 "sh -c 'time telnet 192.0.2.1'", "sh -c '\\telnet 192.0.2.1'", "sh -c 'command telnet 192.0.2.1'",
 "sh -c 'te\\lnet 192.0.2.1'", "sh -c \"$'telnet' 192.0.2.1\"", "sh -c 'tel\\\nnet 192.0.2.1'",
 """sh -c "sh -c 'telnet 192.0.2.1'" """,
 "sh -c \"sh -c 'sh -c \\\"telnet 192.0.2.1\\\"'\"",
 "plink -telnet 192.0.2.1", "plink -raw -P 2001 192.0.2.1", "curl telnet://192.0.2.1:2001", "ssh -t bastion curl telnet://192.0.2.1",
 "python3 -c 'import telnetlib; telnetlib.Telnet(\"192.0.2.1\").interact()'", "expect -c 'spawn telnet 192.0.2.1; interact'",
 "screen telnet 192.0.2.1", "tmux new 'telnet 192.0.2.1'", "cu -l /dev/null", "kermit -J 192.0.2.1", "ckermit -J 192.0.2.1",
 "busybox telnet 192.0.2.1", "/usr/bin/busybox telnet 192.0.2.1", "ssh -t bastion /usr/bin/telnet.netkit x",
 "ncat --ssl x 2001", "ssh -t bastion netcat x 2001", "ssh -t bastion gnu-netcat x 2001", "ssh -t bastion pnetcat x 2001",
 "ssh -t bastion conserver-client x", "ssh -t bastion console -M x r1", "ssh -t bastion minicom -D telnet://x:2001",
 "ssh -t bastion picocom telnet://x", "ssh -t bastion tclsh", "ssh -t bastion mosh x",
 "telnet", "Telnet x", "TELNET.NETKIT x", "./telnet x", "~/bin/telnet x", "$HOME/telnet x",
 "env TELNET=1 telnet x", "env -S 'telnet x'", "ssh bastion -- 'telnet x'",
 "ssh -t bastion someclient 192.0.2.1 23", "ssh -t bastion someclient 192.0.2.1:23", "ssh -t bastion 'someclient 192.0.2.1:23'",
 "someclient -p 23 192.0.2.1", "ssh -t bastion someclient -p 23 x", "sh -c 'ssh -p 23 x; telnet y'",
 "ssh -t bastion -W x:22;telnet y", "sh -c 'telnet x' -W y", "ssh b -W 'h:22;telnet x'",
 "ssh -J 'j;telnet x' b", "ssh -t -J j bastion 'telnet x'",
 "ssh -o 'ProxyJump j' -t bastion 'telnet x'", "ssh -oProxyCommand='nc %h %p' -t bastion telnet x",
 "ssh -t bastion -o ProxyCommand=x telnet y",
]

    @classmethod
    def table(cls) -> list[str]:
        import shlex
        commands = list(cls.CLEAR)
        for depth in range(1, 8):
            command = "telnet 192.0.2.1"
            for _ in range(depth):
                command = "sh -c " + shlex.quote(command)
            commands.append(command)
        return commands

    def test_the_table_is_whole(self):
        self.assertEqual(len(self.table()), 118)

    def test_every_command_is_refused_as_a_devices_command(self):
        for command in self.table():
            with self.subTest(command=command):
                device = self.device("sw-1#\n", connection={"command": command})
                outcome = self.collect(device, no_telnet=True)
                self.assertEqual(device.commands, [])
                self.assertEqual(outcome.failure_cause, collector.CAUSE_TELNET_OFF, outcome.error)

    def test_every_command_is_refused_as_a_jump_hosts_own_proxy_command(self):
        from types import SimpleNamespace
        for command in self.table():
            with self.subTest(command=command):
                hop = SimpleNamespace(name="jw", credentials={}, connections={
                    "cli": {"protocol": "ssh", "ip": "192.0.2.9", "proxy": [{"device": "j2", "command": command}]}})
                j2 = SimpleNamespace(name="j2", credentials={}, connections={"cli": {"protocol": "ssh", "ip": "192.0.2.10"}})
                testbed = SimpleNamespace(devices={"jw": hop, "j2": j2}, custom={})
                device = self.device("sw-1#\n", connection={"protocol": "ssh", "ip": ADDRESS, "proxy": "jw"},
                                     testbed=testbed)
                outcome = self.collect(device, no_telnet=True)
                self.assertEqual(device.commands, [])
                self.assertEqual(outcome.failure_cause, collector.CAUSE_TELNET_OFF, outcome.error)


class Round9JumpHostCommandsAndPacing(LadderTestCase):
    """Round 9 with fakes: every clear or not-plain command as a jump host's own proxy command."""

    def test_every_command_that_is_not_plain_ssh_refuses_as_a_jump_hosts_own_proxy_command(self):
        from types import SimpleNamespace
        table = [*EverySpellingOfTelnetIsTelnet.CLEAR,
                 *(command for command in EverySpellingOfTelnetIsTelnet.ENCRYPTED
                   if not collector.plain_ssh_command(command))]
        self.assertGreater(len(table), 30)
        for command in table:
            with self.subTest(command=command):
                hop = SimpleNamespace(name="jw", credentials={}, connections={
                    "cli": {"protocol": "ssh", "ip": "192.0.2.9", "proxy": {"device": "j2", "command": command}}})
                j2 = SimpleNamespace(name="j2", credentials={}, connections={"cli": {"protocol": "ssh", "ip": "192.0.2.10"}})
                testbed = SimpleNamespace(devices={"jw": hop, "j2": j2}, custom={})
                device = self.device("sw-1#\n", connection={"protocol": "ssh", "ip": ADDRESS, "proxy": "jw"},
                                     testbed=testbed)
                outcome = self.collect(device, no_telnet=True)
                self.assertEqual(device.commands, [])
                self.assertEqual(outcome.failure_cause, collector.CAUSE_TELNET_OFF, outcome.error)

    def test_an_unused_connections_jump_host_is_not_the_logins(self):
        from types import SimpleNamespace
        jh1 = SimpleNamespace(name="jh1", credentials={}, connections={"cli": {"protocol": "ssh", "ip": "192.0.2.9"}})
        d1 = SimpleNamespace(name="d1", credentials={}, testbed=SimpleNamespace(devices={"jh1": jh1}), connections={
            "cli": {"protocol": "ssh", "ip": ADDRESS},
            "alt": {"protocol": "ssh", "ip": "192.0.2.13", "proxy": "jh1"},
        })
        self.assertEqual(collector.used_proxy_names(d1), ())
        self.assertEqual(collector.proxy_names(d1), ("jh1",))
        self.assertFalse(collector.refused_on_the_way(d1, "Permission denied, please try again.\n"))

    def test_a_first_hop_key_refused_by_this_machine_is_this_machines(self):
        from types import SimpleNamespace

        from netstate import hostkeys
        jh = SimpleNamespace(name="jh", credentials={}, connections={"cli": {"protocol": "ssh", "ip": "192.0.2.9"}})
        r1 = SimpleNamespace(name="r1", credentials={}, testbed=SimpleNamespace(devices={"jh": jh}), connections={
            "cli": {"protocol": "ssh", "ip": ADDRESS, "proxy": "jh"}})
        for dialog in (
            "%UNICON-INFO: connection to jh\nHost key verification failed.\n",
            "%UNICON-INFO: connection to jh\nNo ED25519 host key is known for 192.0.2.9 and you have requested "
            "strict checking.\nHost key verification failed.\n",
        ):
            for policy, expected in ((hostkeys.STRICT, collector.CAUSE_HOST_KEY_STRICT),
                                     (hostkeys.ACCEPT_NEW, collector.CAUSE_HOST_KEY_UNPINNED)):
                with self.subTest(dialog=dialog[-60:], host_keys=policy):
                    cause = collector.connect_failure_cause(
                        Exception("failed to connect to r1"), False, dialog,
                        via_jump_host=collector.refused_on_the_way(r1, dialog), host_keys=policy,
                    )
                    self.assertEqual(cause, expected)
        # Once the device's line was typed on the jump host, the refusal is the jump host's.
        typed = "%UNICON-INFO: connection to jh\n%UNICON-INFO: connection to r1\nHost key verification failed.\n"
        self.assertTrue(collector.refused_on_the_way(r1, typed))

    def test_the_tacacs_name_counts_unless_a_credential_the_login_uses_gives_one(self):
        import getpass
        from types import SimpleNamespace
        from unittest import mock
        for local in ("CORP\\jdoe -W 127.0.0.6:23", "CORP\\jdoe"):
            with self.subTest(local=local), mock.patch.object(getpass, "getuser", return_value=local):
                device = self.device(
                    "sw-1#\n", credentials={"default": {"password": "login-secret"},
                                             "other": {"username": "netops", "password": "x"}},
                    testbed=SimpleNamespace(devices={}, custom={}, tacacs={"username": local}),
                )
                outcome = self.collect(device, no_telnet=True)
                self.assertEqual(device.commands, [])
                self.assertEqual(outcome.failure_cause, collector.CAUSE_TELNET_OFF, outcome.error)


@unittest.skipUnless(HAVE_UNICON, "needs unicon")
class TheChoiceIsUniconsOwn(unittest.TestCase):
    """collector.unicon_choice against what unicon itself spawns, shape by shape."""

    SHAPES = (
        ({"cli": "ssh"}, None), ({"x": "ssh"}, None), ({"cli": "ssh", "x": "telnet"}, None),
        ({"a": "ssh"}, None), ({"a": "ssh", "cli": "telnet"}, None), ({"a": "ssh", "b": "ssh", "cli": "telnet"}, None),
        ({"a": "netconf", "cli": "ssh"}, None), ({"b": "telnet", "cli": "ssh"}, None),
        ({"vty": "telnet", "cli": "ssh"}, None), ({"a": "ssh", "b": "netconf", "n": "netconf"}, None),
        ({"defaults": {"via": "cli", "connections": ["a", "b"]}, "cli": "ssh", "a": "telnet", "b": "telnet"}, None),
        ({"defaults": {"connections": ["x", "y"]}, "x": "ssh", "y": "ssh", "cli": "telnet"}, None),
        ({"defaults": {"connections": ["x"]}, "x": "ssh", "cli": "telnet"}, None),
        ({"defaults": {"connections": ["p", "q"]}, "cli": "ssh", "p": "ssh", "q": "telnet"}, "cli"),
        ({"a": "netconf", "cli": "ssh"}, "cli"),
        # Round 9: any two of a to d are a pair; three are refused but on a stack or quad.
        ({"a": "ssh", "c": "telnet"}, None), ({"a": "ssh", "d": "telnet"}, None), ({"b": "ssh", "c": "telnet"}, None),
        ({"c": "ssh", "d": "telnet"}, None), ({"a": "ssh", "c": "ssh", "cli": "ssh"}, None),
        ({"chassis_type": "stack", "a": "ssh", "b": "ssh", "c": "telnet"}, None),
        ({"chassis_type": "quad", "a": "ssh", "b": "ssh", "c": "ssh", "d": "telnet"}, None),
        ({"a": "ssh", "e": "telnet"}, None),
    )

    def test_every_shape(self):
        from unittest import mock

        from genie.testbed import load
        from unicon.eal.backend import pty_backend

        for shape, via in self.SHAPES:
            with self.subTest(shape=shape, via=via):
                connections: dict = {"defaults": {"class": "unicon.Unicon"}}
                addresses = {}
                block: dict = {"os": "iosxe", "type": "router", "connections": connections}
                for number, (name, protocol) in enumerate(shape.items(), start=2):
                    if name == "defaults":
                        connections["defaults"].update(protocol)
                        continue
                    if name == "chassis_type":
                        block["chassis_type"] = protocol
                        continue
                    addresses[name] = f"127.0.0.{number}"
                    connections[name] = {"protocol": protocol, "ip": addresses[name]}
                device = load({
                    "testbed": {"name": "lab", "credentials": {"default": {"username": "u", "password": "P"}}},
                    "devices": {"r1": block},
                }).devices["r1"]
                spawned: list[str] = []
                real_init = pty_backend.Spawn.__init__

                def recording_init(spawn, command, *args, real_init=real_init, spawned=spawned, **kwargs):
                    spawned.append(str(command))
                    return real_init(spawn, "true", *args, **kwargs)

                with mock.patch.object(pty_backend.Spawn, "__init__", recording_init):
                    try:
                        device.connect(connection_timeout=1, learn_hostname=False, log_stdout=False,
                                       init_exec_commands=[], init_config_commands=[], **({"via": via} if via else {}))
                    except Exception:  # noqa: BLE001 - nothing listens; the spawned lines are the answer
                        pass
                used = [name for name, address in addresses.items()
                        if any(line.split()[-1] == address for line in spawned)]
                chosen = collector.unicon_choice(device, via)
                self.assertEqual(sorted(chosen or []), sorted(used), spawned)


def _mock_device_cli() -> str | None:
    import shutil
    beside = Path(sys.executable).parent / "mock_device_cli"
    return str(beside) if beside.exists() else shutil.which("mock_device_cli")


@unittest.skipUnless(HAVE_UNICON and _mock_device_cli(), "needs unicon and its mock devices")
class TwoRouteProcessorsAreBothSpawned(unittest.TestCase):
    """A standard pyATS HA testbed (`a:` and `b:`, nothing naming one), with unicon's own route processors.

    unicon's mock route processors are literal commands, which --no-telnet
    refuses as not plain ssh; the same testbed with ssh addresses under
    --no-telnet is NoTelnetHoldsWhateverTheDefaultsNameAsVia's
    test_two_route_processors_are_left_to_pyats_as_in_0_5_0.
    """

    def test_no_via_is_passed_and_both_route_processors_are_spawned(self):
        from unittest import mock

        from genie.testbed import load
        from unicon.eal.backend import pty_backend

        from tests.test_collector_enable import POLICY
        cli = _mock_device_cli()
        testbed = load({"devices": {"R1": {
            "os": "iosxe", "type": "router",
            "credentials": {"default": {"username": "cisco", "password": "cisco"}},
            "connections": {
                "defaults": {"class": "unicon.Unicon"},
                "a": {"protocol": "ssh", "command": f"{cli} --os iosxe --state general_enable --hostname R1"},
                "b": {"protocol": "ssh", "command": f"{cli} --os iosxe --state standby_exec --hostname R1"},
            },
        }}})
        device = testbed.devices["R1"]
        self.assertEqual(collector.connect_via(device), {})
        spawned: list[str] = []
        passed: list[dict] = []
        real_init = pty_backend.Spawn.__init__
        real_connect = device.connect

        def recording_init(spawn, command, *args, **kwargs):
            spawned.append(str(command))
            return real_init(spawn, command, *args, **kwargs)

        def recording_connect(*args, **kwargs):
            passed.append(dict(kwargs))
            return real_connect(*args, **kwargs)

        root = Path(tempfile.mkdtemp())
        device.connect = recording_connect
        self.addCleanup(lambda: device.__dict__.pop("connect", None))
        with mock.patch.object(pty_backend.Spawn, "__init__", recording_init):
            outcome = collector._collect_device(
                device, POLICY, root, connect_timeout=30, command_timeout=20,
                allow_telnet=False, tolerate_unprivileged=True,
            )
        self.assertTrue(passed)
        self.assertTrue(all("via" not in kwargs for kwargs in passed), passed)
        self.assertTrue(any("general_enable" in command for command in spawned), spawned)
        self.assertTrue(any("standby_exec" in command for command in spawned), spawned)
        self.assertNotEqual(outcome.failure_cause, collector.CAUSE_TELNET_OFF)
        self.assertIn("DualRP", type(device.default).__name__)


class AParserCannotWriteThroughTheSpawnsOwnSend(unittest.TestCase):
    """The parse guard: unicon's pty spawn writes through `_send`, which 0.5.0 left open."""

    def device(self, parser):
        from tests.test_parse_guard import FakeGenieDevice

        device = FakeGenieDevice(parser)
        spawn = device.connection.spawn
        spawn._send = lambda data: spawn.wire.append(f"_send:{data}")
        return device

    def test_a_write_through_it_is_refused(self):
        device = self.device(lambda dev, out: dev.connection.spawn._send("show version\r"))
        with self.assertRaises(collector.ParseRefused) as caught:
            collector.guarded_parse(device, "iosxe", "show version", "x")
        self.assertEqual([command.strip() for command in caught.exception.commands], ["show version"])
        self.assertNotIn("_send:show version\r", device.wire)

    def test_a_write_of_nothing_still_passes(self):
        device = self.device(lambda dev, out: (dev.connection.spawn._send(""), {})[1])
        collector.guarded_parse(device, "iosxe", "show version", "x")
        self.assertIn("_send:", device.wire)


class AJumpHostsKeyQuestionIsAnsweredByThePins(unittest.TestCase):
    """Behind a jump host under accept-new: a pinned device's key is answered by its pin."""

    KEY = ED25519_KEY

    def question(self, fingerprint: str, address: str = ADDRESS, other_names: int = 0) -> str:
        names = "".join(f"    host-{index}.example.net\n" for index in range(other_names))
        return (
            f"The authenticity of host '{address} ({address})' can't be established.\n"
            f"ED25519 key fingerprint is {fingerprint}.\n"
            + (f"This host key is known by the following other names/addresses:\n{names}" if names else "")
            + "Are you sure you want to continue connecting (yes/no/[fingerprint])? "
        )

    def pins(self, address: str = ADDRESS):
        path = Path(tempfile.mkdtemp()) / "known_hosts"
        path.write_text(f"{address} ssh-ed25519 {self.KEY}\n")
        return path

    def test_the_pinned_key_is_yes_another_key_is_no_and_an_unpinned_one_is_new(self):
        from netstate import hostkeys
        pins = self.pins()
        self.assertEqual(collector.pinned_answer(self.question(hostkeys.fingerprint(self.KEY)), pins), "yes")
        self.assertEqual(collector.pinned_answer(self.question("SHA256:" + "A" * 43), pins), "no")
        self.assertEqual(collector.pinned_answer(self.question("SHA256:" + "A" * 43, "192.0.2.99"), pins), "new")

    @unittest.skipUnless(HAVE_UNICON, "unicon is not installed")
    def test_a_changed_key_behind_a_jump_host_is_reported_as_changed(self):
        from types import SimpleNamespace
        from unittest import mock

        from tests.test_access_policy import HOP_TYPED, SteppingDevice
        from tests.test_collector_enable import POLICY
        pins = self.pins()
        question = self.question("SHA256:" + "A" * 43)

        class AskingDevice(SteppingDevice):
            def connect(self, **kwargs):
                reply = kwargs.get("connect_reply")
                spawn = mock.Mock()
                spawn.match = SimpleNamespace(match_output=question)
                reply.statements[0].action(spawn)
                self.typed = [call.args[0] for call in spawn.sendline.call_args_list]
                super().connect(**kwargs)

        root = Path(tempfile.mkdtemp())
        device = AskingDevice(
            dialogs=[HOP_TYPED + question + "\nHost key verification failed.\njump$ \n"],
            connect_errors=[RuntimeError("failed to connect to emo_mce_1")],
            connections={"cli": {"protocol": "ssh", "ip": ADDRESS, "proxy": "jumphost"}},
            credentials={"default": {"username": "netops", "password": "login-secret"}},
        )
        device.default._logfile = str(root / "dialog.log")
        outcome = collector._collect_device(
            device, POLICY, root, known_hosts=pins, host_keys="accept-new", allow_telnet=True,
        )
        self.assertEqual(device.typed, ["no"])
        self.assertEqual(outcome.failure_cause, collector.CAUSE_HOST_KEY_CHANGED)
        self.assertIn("differs from the one pinned", outcome.error)

    @unittest.skipUnless(HAVE_UNICON, "unicon is not installed")
    def test_unicon_is_never_left_to_answer_yes(self):
        from unicon.eal.expect import Spawn

        def answered(question: str, pins) -> str:
            script = Path(tempfile.mkdtemp()) / "ask.py"
            script.write_text(
                "import sys, time\n"
                f"sys.stdout.write({question!r}); sys.stdout.flush()\n"
                "sys.stdin.readline(); time.sleep(0.5)\n"
            )
            spawn = Spawn(f"{sys.executable} {script}")
            typed: list[str] = []
            real = spawn.sendline
            spawn.sendline = lambda text="": (typed.append(text), real(text))[1]
            try:
                dialog = collector.login_dialog((), accept_new_host_key=True, known_hosts=pins)
                try:
                    dialog.process(spawn, timeout=5)
                except Exception:  # noqa: BLE001 - the script ends; what it was told is the point
                    pass
            finally:
                spawn.close()
            return "answer:" + ",".join(typed)

        pins = self.pins()
        self.assertIn("answer:no", answered(self.question("SHA256:" + "A" * 43), pins))
        self.assertIn("answer:yes", answered(self.question("SHA256:" + "A" * 43, "192.0.2.99"), pins))
        # A paragraph longer than the whole question allows is answered no, not by unicon.
        self.assertIn("answer:no", answered(self.question("SHA256:" + "A" * 43, "192.0.2.99", other_names=300), pins))


class APinnedAddressBehindAJumpHostIsNotTypedOverTelnet(LadderTestCase):
    """The pin rule holds behind a jump host too: the hop's telnet would carry the password in clear."""

    def test_a_reset_and_a_crypto_failure_on_the_hop(self):
        from tests.test_access_policy import HOP_TYPED
        for failure in (
            f"kex_exchange_identification: read: Connection reset by peer\nConnection reset by {ADDRESS} port 22\njump$ \n",
            f"ssh_dispatch_run_fatal: Connection to {ADDRESS} port 22: error in libcrypto\njump$ \n",
        ):
            with self.subTest(failure=failure):
                pins = self.root / "known_hosts"
                pins.write_text(f"{ADDRESS} ssh-ed25519 {ED25519_KEY}\n")
                device = self.device(
                    HOP_TYPED + failure, HOP_TYPED + "sw-1#\n", errors=[CONNECT_FAILED, None],
                    connection={"protocol": "ssh", "ip": ADDRESS, "proxy": "jumphost"},
                )
                outcome = self.collect(device, known_hosts=pins)
                self.assertFalse(outcome.connected)
                self.assertNotIn("telnet", [step["protocol"] for step in device.steps])
                self.assertIn("SSH host key pinned", outcome.error)


try:
    from pyats.connections import BaseConnection
    from pyats.topology import loader
    HAVE_PYATS = True
except Exception:  # noqa: BLE001 - any import failure means "not here"
    HAVE_PYATS = False


OPENED: list[tuple[str | None, str]] = []


if HAVE_PYATS:
    class RecordingConnection(BaseConnection):
        """A pyATS connection that records which block it was built from and refuses the login."""

        def connect(self):
            info = dict(getattr(self, "connection_info", {}) or {})
            OPENED.append((getattr(self, "via", None), str(info.get("protocol") or info.get("command") or "")))
            raise ConnectionError("refused by the test")

        @property
        def connected(self):
            return False

        def disconnect(self):
            pass

        def execute(self, *args, **kwargs):
            raise AssertionError("nothing is sent")

        def configure(self, *args, **kwargs):
            raise AssertionError("nothing is sent")

    sys.modules.setdefault("release051_fakeconn", types.ModuleType("release051_fakeconn"))
    sys.modules["release051_fakeconn"].RecordingConnection = RecordingConnection  # type: ignore[attr-defined] - a module made at run time


@unittest.skipUnless(HAVE_PYATS, "pyATS is not installed")
class NoTelnetHoldsWhateverTheDefaultsNameAsVia(unittest.TestCase):
    """--no-telnet: `connections: defaults: via:` naming a telnet connection is not a way round it."""

    TESTBED = """
        devices:
          r1:
            os: iosxe
            type: router
            credentials: {default: {username: netops, password: login-secret}}
            connections:
              defaults: {class: release051_fakeconn.RecordingConnection, via: %s}
              cli: {protocol: ssh, ip: 127.0.0.1, port: 2299}
              a: {protocol: telnet, ip: 127.0.0.1, port: 2323}
    """

    def setUp(self):
        OPENED.clear()
        self.tmp = Path(tempfile.mkdtemp())

    def device(self, via: str):
        path = self.tmp / "testbed.yaml"
        path.write_text(textwrap.dedent(self.TESTBED % via))
        return loader.load(str(path)).devices["r1"]

    def collect(self, device, **kwargs):
        from tests.test_collector_enable import POLICY
        return collector._collect_device(device, POLICY, self.tmp, **kwargs)

    def test_a_defaults_via_that_names_telnet_is_refused_with_nothing_sent(self):
        outcome = self.collect(self.device("a"), allow_telnet=True, no_telnet=True)
        self.assertEqual(OPENED, [])
        self.assertEqual(outcome.failure_cause, collector.CAUSE_TELNET_OFF)

    def test_every_decision_and_the_login_are_on_the_same_connection(self):
        device = self.device("cli")
        self.assertEqual(collector.cli_connection_name(device), "cli")
        self.assertEqual(collector.connect_via(device), {"via": "cli"})
        self.collect(device, allow_telnet=False, no_telnet=True)
        self.assertTrue(OPENED)
        self.assertTrue(all(protocol == "ssh" for _, protocol in OPENED), OPENED)

    def test_a_defaults_via_that_names_no_connection_is_a_testbed_error(self):
        outcome = self.collect(self.device("nowhere"), no_telnet=True)
        self.assertEqual(OPENED, [])
        self.assertEqual(outcome.failure_cause, collector.CAUSE_TESTBED)

    def load(self, text: str):
        path = self.tmp / "testbed.yaml"
        path.write_text(textwrap.dedent(text))
        return loader.load(str(path))

    def test_the_connection_used_decides_the_reverse_case(self):
        # `cli` says telnet, the defaults send the login over ssh: under
        # --no-telnet the login goes ahead, over ssh, and telnet is never opened.
        devices = self.load("""
            devices:
              r1:
                os: iosxe
                type: router
                credentials: {default: {username: netops, password: login-secret}}
                connections:
                  defaults: {class: release051_fakeconn.RecordingConnection, via: s}
                  cli: {protocol: telnet, ip: 127.0.0.1, port: 2323}
                  s: {protocol: ssh, ip: 127.0.0.1, port: 2299}
        """).devices
        outcome = self.collect(devices["r1"], allow_telnet=False, no_telnet=True)
        self.assertNotEqual(outcome.failure_cause, collector.CAUSE_TELNET_OFF)
        self.assertTrue(OPENED)
        self.assertEqual({(via, protocol) for via, protocol in OPENED}, {("s", "ssh")})

    def test_a_jump_host_with_any_telnet_connection_is_refused(self):
        devices = self.load("""
            devices:
              jh1:
                os: linux
                type: linux
                connections:
                  defaults: {class: release051_fakeconn.RecordingConnection}
                  ssh: {protocol: ssh, ip: 127.0.0.1, port: 2299}
                  console: {protocol: telnet, ip: 127.0.0.1, port: 2323}
              r1:
                os: iosxe
                type: router
                credentials: {default: {username: netops, password: login-secret}}
                connections:
                  defaults: {class: release051_fakeconn.RecordingConnection}
                  cli: {protocol: ssh, ip: 192.0.2.12, proxy: jh1}
        """).devices
        outcome = self.collect(devices["r1"], allow_telnet=True, no_telnet=True)
        self.assertEqual(OPENED, [])
        self.assertEqual(outcome.failure_cause, collector.CAUSE_TELNET_OFF)
        self.assertIn("jump host jh1", outcome.error)

    def test_a_jump_host_with_cli_ssh_beside_telnet_connections_is_refused(self):
        # Round 3: unicon is given no via for a proxy; `cli` beside a telnet
        # `a:` decides nothing, and `a:` carried the jump password in clear.
        for telnet in ("a: {protocol: telnet, ip: 127.0.0.6, port: 2001}",
                       "a: {protocol: telnet, ip: 127.0.0.6, port: 2001}\n                  b: {protocol: telnet, ip: 127.0.0.7, port: 2001}"):
            with self.subTest(telnet=telnet):
                OPENED.clear()
                devices = self.load(f"""
            devices:
              jh1:
                os: linux
                type: linux
                connections:
                  defaults: {{class: release051_fakeconn.RecordingConnection}}
                  cli: {{protocol: ssh, ip: 127.0.0.1, port: 2299}}
                  {telnet}
              r1:
                os: iosxe
                type: router
                credentials: {{default: {{username: netops, password: login-secret}}}}
                connections:
                  defaults: {{class: release051_fakeconn.RecordingConnection}}
                  cli: {{protocol: ssh, ip: 192.0.2.12, proxy: jh1}}
                """).devices
                outcome = self.collect(devices["r1"], allow_telnet=True, no_telnet=True)
                self.assertEqual(OPENED, [])
                self.assertEqual(outcome.failure_cause, collector.CAUSE_TELNET_OFF)

    def test_a_quoted_remote_telnet_command_is_refused_with_nothing_opened(self):
        devices = self.load("""
            devices:
              r1:
                os: iosxe
                type: router
                credentials: {default: {username: admin, password: Secr3tPw}}
                connections:
                  defaults: {class: release051_fakeconn.RecordingConnection}
                  cli: {command: "sh -c 'telnet 127.0.0.1 2323'"}
        """).devices
        outcome = self.collect(devices["r1"], allow_telnet=True, no_telnet=True)
        self.assertEqual(OPENED, [])
        self.assertEqual(outcome.failure_cause, collector.CAUSE_TELNET_OFF)

    def test_a_jump_host_with_an_unused_telnet_console_is_refused(self):
        # Round 9: under --no-telnet every connection on the path must pass,
        # used or not; unicon's choice is not modelled by the gate (round 8's
        # model missed a+c pairs and a jump host's own proxy command).
        devices = self.load("""
            devices:
              jh1:
                os: linux
                type: linux
                connections:
                  defaults: {class: release051_fakeconn.RecordingConnection, via: cli}
                  cli: {protocol: ssh, ip: 127.0.0.1, port: 2299}
                  console: {protocol: telnet, ip: 127.0.0.1, port: 2323}
              r1:
                os: iosxe
                type: router
                credentials: {default: {username: netops, password: login-secret}}
                connections:
                  defaults: {class: release051_fakeconn.RecordingConnection}
                  cli: {protocol: ssh, ip: 192.0.2.12, proxy: jh1}
        """).devices
        outcome = self.collect(devices["r1"], allow_telnet=True, no_telnet=True)
        self.assertEqual(outcome.failure_cause, collector.CAUSE_TELNET_OFF)
        self.assertIn("remove unused telnet entries from jump hosts", outcome.error)

    def test_two_route_processors_are_left_to_pyats_as_in_0_5_0(self):
        # `a:` and `b:` and nothing that names one: pyATS builds a connection
        # to both; `via="a"` would build one to `a` only.
        devices = self.load("""
            devices:
              r1:
                os: iosxe
                type: router
                credentials: {default: {username: netops, password: login-secret}}
                connections:
                  defaults: {class: release051_fakeconn.RecordingConnection}
                  a: {protocol: ssh, ip: 127.0.0.1, port: 2299}
                  b: {protocol: ssh, ip: 127.0.0.1, port: 2298}
        """).devices
        self.assertEqual(collector.connect_via(devices["r1"]), {})
        self.collect(devices["r1"], allow_telnet=False, no_telnet=True)
        self.assertTrue(OPENED)
        self.assertTrue(all(via is None for via, _ in OPENED), OPENED)

    def test_with_nothing_naming_the_connection_any_telnet_one_is_refused(self):
        devices = self.load("""
            devices:
              r1:
                os: iosxe
                type: router
                credentials: {default: {username: netops, password: login-secret}}
                connections:
                  defaults: {class: release051_fakeconn.RecordingConnection}
                  a: {protocol: ssh, ip: 127.0.0.1, port: 2299}
                  b: {protocol: telnet, ip: 127.0.0.1, port: 2323}
        """).devices
        outcome = self.collect(devices["r1"], allow_telnet=True, no_telnet=True)
        self.assertEqual(OPENED, [])
        self.assertEqual(outcome.failure_cause, collector.CAUSE_TELNET_OFF)

    def test_the_defaults_block_is_never_taken_for_a_connection(self):
        device = self.device("a")
        del device.connections["cli"]
        del device.connections["a"]
        self.assertIsNone(collector._cli_connection(device))


if __name__ == "__main__":
    unittest.main()


"""
Unified Alert Verification Engine
===================================
Sits between every detection engine and the alert output.
Every alert passes through verification before the user sees it.

Verifies by alert type:
- Threat Intel IP:    Multi-feed cross-check, reverse DNS, feed age, cloud check
- Threat Intel DNS:   Domain age (WHOIS), SSL cert check, registration info
- Port Scan:          Source locality, known scanner services, scan pattern
- Brute Force:        Source reputation, geo origin, target service check
- Data Exfiltration:  Destination service identification, process context
- DNS Tunneling:      Domain structure analysis, known CDN patterns
- Suspicious TLD:     Domain age, registrar reputation, content check
- ML Anomaly:         Activity correlation (updates, downloads, streaming)
- IOC Process:        Digital signature, location, hash, parent chain (via ProcessVerifier)
- ARP Spoofing:       Gateway MAC validation, historical MAC stability
- SYN/ICMP Flood:     Source locality, rate context
- Blacklist:          Confirms IP is still in blacklist, adds context

Each alert gets:
- verdict: VERIFIED_THREAT, LIKELY_THREAT, INCONCLUSIVE, LIKELY_FALSE_POSITIVE, FALSE_POSITIVE
- confidence: 0-100%
- reasoning: list of factors that led to the verdict
- severity may be upgraded or downgraded based on verification
"""

import re
import time
import socket
import threading
import logging

from src.net_detect import tenant_named_suffix
from src.upload_history import GROWTH

logger = logging.getLogger("NetSentinel.AlertVerify")


class AlertVerdict:
    FALSE_POSITIVE = "FALSE_POSITIVE"
    LIKELY_FALSE_POSITIVE = "LIKELY_FALSE_POSITIVE"
    INCONCLUSIVE = "INCONCLUSIVE"
    LIKELY_THREAT = "LIKELY_THREAT"
    VERIFIED_THREAT = "VERIFIED_THREAT"


# Known network scanner services that scan the entire internet
KNOWN_SCANNER_IPS_DOMAINS = {
    'shodan.io', 'censys.io', 'shadowserver.org',
    'binaryedge.io', 'zoomeye.org', 'onyphe.io',
    'recyber.net', 'stretchoid.com', 'internet-measurement.com',
    'internet-census.org',
}

# Known backup/sync/update services that generate large legitimate transfers.
# Only names their provider holds: cloudfront.net, objects.githubusercontent.com,
# cdn.discordapp.com, media.discordapp.net and dl.dropboxusercontent.com were
# here, and anyone has an endpoint or a file under those
# (net_detect.TENANT_NAMED_DOMAINS), so an upload to one is no known service.
KNOWN_TRANSFER_SERVICES = {
    'windowsupdate.com', 'download.microsoft.com', 'delivery.mp.microsoft.com',
    'officecdn.microsoft.com', 'update.microsoft.com',
    'dl.google.com', 'redirector.googlevideo.com', 'cache.google.com',
    'swcdn.apple.com', 'updates.cdn-apple.com', 'appldnld.apple.com',
    'steampowered.com', 'steamcontent.com', 'content.steampowered.com',
    'epicgames-download1.akamaized.net', 'download.epicgames.com',
    'dropbox.com',
    'onedrive.live.com', 'skyapi.onedrive.live.com',
    'icloud-content.com',
    'drive.google.com', 'docs.google.com',
    'github.com',
    'releases.ubuntu.com', 'archive.ubuntu.com',
    'akamai.net', 'akamaized.net',
    'fbcdn.net',
}

# Programs that move data for a living, by name, for when the process verifier
# cannot look at their signature. A name explains an upload and can offset what
# counts against it; it never takes one to LOW (see _verify_data_exfil).
KNOWN_TRANSFER_PROCESSES = {
    'onedrive.exe', 'dropbox.exe', 'googledrivesync.exe', 'icloudservices.exe',
    'steam.exe', 'steamwebhelper.exe', 'chrome.exe', 'firefox.exe', 'msedge.exe',
    'windowsupdate', 'svchost.exe', 'bits',
}

# General-purpose tools attackers upload with ("living off the land"). Signed by
# Microsoft or another trusted publisher, so a signature check would vouch for
# the upload; for these it is no evidence either way.
UPLOAD_TOOLS = {
    'powershell.exe', 'pwsh.exe', 'curl.exe', 'bitsadmin.exe', 'certutil.exe',
    'mshta.exe', 'rundll32.exe', 'regsvr32.exe', 'wscript.exe', 'cscript.exe',
    'cmd.exe', 'ftp.exe', 'scp.exe', 'sftp.exe', 'tftp.exe', 'rclone.exe',
    'python.exe', 'pythonw.exe', 'wget.exe', 'nc.exe', 'ncat.exe',
}

# Programs that run whatever they are handed: a script, a DLL, a project file,
# an installer from a URL. The file is its publisher's and its signature
# verifies, which says nothing about the code it is running or where that code
# connects.
CODE_RUNNERS = UPLOAD_TOOLS | {
    'msbuild.exe', 'installutil.exe', 'regasm.exe', 'regsvcs.exe', 'msiexec.exe',
    'wmic.exe', 'cmstp.exe', 'odbcconf.exe', 'forfiles.exe', 'hh.exe',
    'java.exe', 'javaw.exe', 'node.exe', 'wsl.exe', 'bash.exe',
}


def _common_name(subject):
    """'Tailscale Inc.' from 'CN=Tailscale Inc., O=Tailscale Inc., C=CA'; else the whole."""
    m = re.search(r'(?:^|,\s*)CN=("?)([^,"]+)\1', str(subject or ''))
    return m.group(2).strip() if m else str(subject or '').strip()

# Common CDN patterns that generate high-entropy subdomains (not DGA).
#
# These used to exonerate tunnels. A pure-hex label is exactly what dnscat2 and
# many exfiltration tools send, and the bare words (cdn, edge, lb, pool...) were
# matched anywhere in the label, so a long base32 string containing "lb" passed
# as a load balancer. Now a word only counts as a whole leading label word, and
# the hash-shaped patterns only count under a known cloud or CDN domain. And a
# word label only counts when nothing else is left of the registered domain:
# "v1." in front of 52 hex characters is the tunnel's own choice of first label
# (AlertVerifier._verify_dns_tunnel).
CDN_SUBDOMAIN_PATTERNS = [
    r'^(?:cdn|cache|static|assets|media|edge|origin|lb|pool|img|images)(?:\d{0,3}|-[a-z0-9-]{1,20})$',
    r'^v\d{1,3}$',                         # Version labels: v1, v2
    r'^[a-z]{2}\d{0,2}$',                  # Region codes: us, eu2
]
CDN_HASH_PATTERNS = [
    r'^[a-f0-9]{24,64}$',                  # Hex hashes (CDN cache keys)
    r'^[a-z0-9]{20,}-[a-z0-9]+$',          # CDN asset IDs
]


class AlertVerifier:
    """
    Unified verification engine for all alert types.
    Call verify_alert(alert, context) before emitting any alert.
    """

    def __init__(self, config, net_env=None, threat_intel=None, process_verifier=None):
        self.config = config
        self.net_env = net_env
        self.threat_intel = threat_intel
        self.process_verifier = process_verifier

        legacy = config.get('ml', 'anomaly_threshold', default=None)
        self.alert_threshold = config.get('ml', 'alert_threshold', default=legacy or 0.25)

        # Reverse DNS, only when verification.reverse_dns is on: the question goes
        # to the address's own name server, which for an attacker is the
        # attacker's, and the hard rule says nothing about the owner's traffic
        # leaves for lookups (owner's decision, 2026-11-15; outside review N11).
        self.reverse_dns = bool(config.get('verification', 'reverse_dns', default=False))
        # Reverse DNS cache: {ip: (hostname, timestamp)}
        self._rdns_cache = {}
        self._rdns_ttl = 600  # 10 minutes
        self._rdns_pending = set()
        self._rdns_lock = threading.Lock()

        # IP reputation cache: {ip: (score, factors, timestamp)}
        self._ip_rep_cache = {}

        # Domain info cache
        self._domain_cache = {}

        # Stats
        self.stats = {
            'total_verified': 0,
            'false_positives': 0,
            'likely_false_positives': 0,
            'inconclusive': 0,
            'likely_threats': 0,
            'verified_threats': 0,
        }

        logger.info("Alert Verifier initialized.")

    def verify_alert(self, alert, ids_engine=None):
        """
        Run verification checks appropriate for the alert type.
        Modifies alert.evidence in place with verification results.
        May adjust alert.severity based on findings.

        Returns the verdict string.
        """
        self.stats['total_verified'] += 1

        rule = alert.rule_id
        # Bind the alert's own dict, never a fresh one. `alert.evidence if
        # alert.evidence else {}` rebinds to a new local whenever evidence is empty,
        # so the verdict written below never reached the alert — silently dropping
        # verification for every alert raised without evidence.
        if alert.evidence is None:
            alert.evidence = {}
        evidence = alert.evidence

        try:
            if rule == 'THREAT-INTEL-IP':
                verdict_info = self._verify_threat_intel_ip(alert, evidence, ids_engine)
            elif rule == 'THREAT-INTEL-DOMAIN':
                verdict_info = self._verify_threat_intel_domain(alert, evidence)
            elif rule == 'PORT-SCAN':
                verdict_info = self._verify_port_scan(alert, evidence)
            elif rule == 'BRUTE-FORCE':
                verdict_info = self._verify_brute_force(alert, evidence)
            elif rule == 'DATA-EXFIL':
                verdict_info = self._verify_data_exfil(alert, evidence, ids_engine)
            elif rule == 'DNS-TUNNEL':
                verdict_info = self._verify_dns_tunnel(alert, evidence)
            elif rule == 'DNS-BAD-TLD':
                verdict_info = self._verify_suspicious_tld(alert, evidence)
            elif rule == 'DNS-FLOOD':
                verdict_info = self._verify_dns_flood(alert, evidence)
            elif rule == 'ML-ANOMALY':
                verdict_info = self._verify_ml_anomaly(alert, evidence)
            elif rule in ('IOC-SUSPICIOUS-PROC', 'IOC-PROC-NAME',
                          'IOC-LISTEN-PORT', 'IOC-ACTIVE-THREAT'):
                verdict_info = self._verify_ioc_process(alert, evidence, ids_engine)
            elif rule == 'ARP-SPOOF':
                verdict_info = self._verify_arp_spoof(alert, evidence)
            elif rule in ('SYN-FLOOD', 'SYN-FLOOD-TARGET', 'ICMP-FLOOD'):
                verdict_info = self._verify_flood(alert, evidence)
            elif rule == 'UNIFI-IPS':
                verdict_info = self._verify_gateway_threat(alert, evidence, ids_engine)
            elif rule in ('BAD-PORT', 'BL-PORT'):
                verdict_info = self._verify_bad_port(alert, evidence)
            elif rule in ('BL-IP-SRC', 'BL-IP-DST'):
                verdict_info = self._verify_blacklist(alert, evidence)
            elif rule == 'FORENSICS-INSECURE-SVC':
                verdict_info = self._verify_insecure_service(alert, evidence)
            elif rule == 'FORENSICS-CREDENTIAL':
                verdict_info = self._verify_credential_exposure(alert, evidence)
            elif rule == 'FORENSICS-SENSITIVE-DATA':
                verdict_info = self._verify_sensitive_data(alert, evidence)
            elif rule in ('IOC-TOR', 'IOC-DGA', 'IOC-DOH-BYPASS'):
                verdict_info = self._verify_ioc_network(alert, evidence)
            elif rule == 'ODD-HOURS':
                verdict_info = self._verify_odd_hours(alert, evidence)
            elif rule == 'REMOTE-SERVICE':
                verdict_info = self._verify_remote_service(alert, evidence)
            else:
                verdict_info = self._default_verdict(alert, evidence)
        except Exception as e:
            logger.debug("Verification error for %s: %s", rule, e)
            verdict_info = {
                'verdict': AlertVerdict.INCONCLUSIVE,
                'confidence': 0,
                'reasoning': [f'Verification error: {e}'],
            }

        # Apply verdict to alert
        verdict = verdict_info['verdict']
        evidence['alert_verification'] = {
            'verdict': verdict,
            'confidence': f"{verdict_info.get('confidence', 0):.0%}",
            'reasoning': verdict_info.get('reasoning', []),
            'auto_assessment': verdict_info.get('summary', ''),
        }

        # Adjust severity based on verdict
        self._adjust_severity(alert, verdict, verdict_info.get('confidence', 0))

        # Update stats
        stat_key = {
            AlertVerdict.FALSE_POSITIVE: 'false_positives',
            AlertVerdict.LIKELY_FALSE_POSITIVE: 'likely_false_positives',
            AlertVerdict.INCONCLUSIVE: 'inconclusive',
            AlertVerdict.LIKELY_THREAT: 'likely_threats',
            AlertVerdict.VERIFIED_THREAT: 'verified_threats',
        }.get(verdict, 'inconclusive')
        self.stats[stat_key] += 1

        return verdict

    def _adjust_severity(self, alert, verdict, confidence):
        """Adjust alert severity based on verification verdict."""
        if verdict == AlertVerdict.FALSE_POSITIVE:
            alert.severity = 'LOW'
            alert.title = f"[FALSE POSITIVE] {alert.title}"
        elif verdict == AlertVerdict.LIKELY_FALSE_POSITIVE:
            alert.severity = 'LOW'
            alert.title = f"[LIKELY SAFE] {alert.title}"
        elif verdict == AlertVerdict.VERIFIED_THREAT and confidence > 0.5:
            # Not for an exposure (src/exposures.py): confirmed there means the
            # condition is certainly there, not that it is worse than rated.
            from src.exposures import exposure_key
            if alert.severity in ('LOW', 'MEDIUM') and exposure_key(alert) is None:
                alert.severity = 'HIGH'
            alert.title = f"[CONFIRMED] {alert.title}"
        elif verdict == AlertVerdict.LIKELY_THREAT and confidence > 0.5:
            alert.title = f"[LIKELY THREAT] {alert.title}"

    # ═══════════════════════════════════════════════════════════════
    # THREAT INTEL IP
    # ═══════════════════════════════════════════════════════════════
    def _verify_threat_intel_ip(self, alert, evidence, ids_engine):
        reasoning = []
        score = 0  # Positive = more likely threat

        ip = evidence.get('matched_ip', '')
        category = evidence.get('threat_category', '')

        # Check if IP is in multiple feeds (stronger signal)
        if self.threat_intel:
            feeds_matched = 0
            # The cached check already ran — check if we can determine multi-feed
            if category in ('Botnet C2', 'Malicious SSL'):
                feeds_matched += 2
                reasoning.append(f"High-confidence threat category: {category}")
                score += 3
            else:
                score += 1

        # Check cloud association
        is_cloud = evidence.get('is_shared_cloud_ip', False)
        cloud_domains = evidence.get('cloud_domains', [])
        unknown_domains = evidence.get('unknown_domains', [])
        associated = evidence.get('associated_domains', [])

        if is_cloud and not unknown_domains:
            reasoning.append(f"Shared cloud IP serving known services: {', '.join(cloud_domains[:3])}")
            score -= 3
        elif is_cloud and unknown_domains:
            reasoning.append(f"Cloud IP with both known ({', '.join(cloud_domains[:2])}) "
                            f"and unknown ({', '.join(unknown_domains[:2])}) domains")
            score += 0  # Neutral
        elif not associated or associated == ['No domain resolved — direct IP connection']:
            reasoning.append("Direct IP connection with no DNS resolution — suspicious")
            score += 2

        # Reverse DNS check
        state, rdns = self._reverse_dns_state(ip)
        if state == 'found':
            # Shown, never a reason to trust: whoever controls the address writes
            # its reverse DNS, and a C2 server's can say anything.
            reasoning.append(f"Reverse DNS: {rdns}")
        elif state == 'none':
            reasoning.append("No reverse DNS record — common for malicious infrastructure")
            score += 1
        # 'pending' (asked, no answer yet) and 'off' say nothing. A lookup is
        # started on first sight and answers later, so the first alert for every
        # address took the point and the sentence (outside review, N9).

        # Determine verdict
        if score <= -2:
            verdict = AlertVerdict.LIKELY_FALSE_POSITIVE
            summary = "IP appears to be shared cloud infrastructure serving legitimate services"
        elif score <= 0:
            verdict = AlertVerdict.INCONCLUSIVE
            summary = "Cannot determine if this is a genuine threat or shared infrastructure"
        elif score <= 2:
            verdict = AlertVerdict.LIKELY_THREAT
            summary = "Multiple indicators suggest this IP is genuinely malicious"
        else:
            verdict = AlertVerdict.VERIFIED_THREAT
            summary = "High-confidence threat: known malicious infrastructure"

        return {
            'verdict': verdict,
            'confidence': min(abs(score) / 5, 1.0),
            'reasoning': reasoning,
            'summary': summary,
        }

    # ═══════════════════════════════════════════════════════════════
    # THREAT INTEL DOMAIN
    # ═══════════════════════════════════════════════════════════════
    def _verify_threat_intel_domain(self, alert, evidence):
        reasoning = []
        score = 0

        domain = evidence.get('queried_domain', '')
        confidence_level = evidence.get('confidence', 'LOW')
        hosted_on_cloud = evidence.get('hosted_on_cloud', False)

        # First-party cloud domains should never have reached here (filtered in IDS)
        # but double-check just in case. A tenant's own name under a cloud's
        # suffix does reach here, and is the tenant's, not the cloud's.
        if self.net_env and self.net_env.is_known_cloud_domain(domain) \
                and not tenant_named_suffix(domain):
            reasoning.append(f"First-party cloud service domain: {domain}")
            reasoning.append("Listed in feed because users share malicious content THROUGH the service")
            return {'verdict': AlertVerdict.FALSE_POSITIVE, 'confidence': 0.95,
                    'reasoning': reasoning,
                    'summary': f'{domain} is a legitimate cloud service. It appears in threat '
                               f'feeds because malicious content gets shared through it, not '
                               f'because the domain itself is malicious.'}

        if confidence_level == 'HIGH':
            reasoning.append("Domain found with HIGH confidence in threat feed (exact match)")
            score += 3
        elif confidence_level == 'MEDIUM':
            reasoning.append("Domain matched via parent domain in threat feed")
            score += 1

        if hosted_on_cloud:
            reasoning.append("Domain is on shared cloud hosting (anyone can deploy here)")
            score -= 1

        # Check domain age via structure analysis
        parts = domain.split('.')
        if len(parts) > 4:
            reasoning.append(f"Deep subdomain nesting ({len(parts)} levels) — common for malicious domains")
            score += 1

        # Very short or random-looking domain
        main_label = parts[0] if parts else ''
        if len(main_label) > 20 and not any(c.isalpha() and c.isupper() for c in main_label):
            reasoning.append("Domain label appears randomly generated")
            score += 1

        # Check TLD reputation
        tld = '.' + parts[-1] if parts else ''
        high_abuse_tlds = {'.xyz', '.top', '.buzz', '.tk', '.ml', '.ga', '.cf', '.gq', '.icu'}
        if tld in high_abuse_tlds:
            reasoning.append(f"Uses high-abuse TLD: {tld}")
            score += 1

        if score >= 3:
            verdict = AlertVerdict.VERIFIED_THREAT
            summary = "Domain shows strong malicious indicators"
        elif score >= 1:
            verdict = AlertVerdict.LIKELY_THREAT
            summary = "Domain has suspicious characteristics"
        elif score >= 0:
            verdict = AlertVerdict.INCONCLUSIVE
            summary = "Cannot determine domain legitimacy with certainty"
        else:
            verdict = AlertVerdict.LIKELY_FALSE_POSITIVE
            summary = "Domain appears to be on shared infrastructure, likely safe"

        return {'verdict': verdict, 'confidence': min(abs(score)/4, 1.0),
                'reasoning': reasoning, 'summary': summary}

    # ═══════════════════════════════════════════════════════════════
    # PORT SCAN
    # ═══════════════════════════════════════════════════════════════
    def _verify_port_scan(self, alert, evidence):
        reasoning = []
        score = 0

        scanner_ip = evidence.get('scanner_ip', alert.src_ip)
        ports = evidence.get('ports_scanned', [])
        port_count = evidence.get('unique_port_count', 0)

        # Check if scanner is local (same subnet)
        if self._is_local_ip(scanner_ip):
            reasoning.append(f"Scanner is on local network ({scanner_ip})")
            # Could be a compromised device OR a misconfigured one
            score += 1  # Still suspicious but less than external
        else:
            reasoning.append(f"External scanner: {scanner_ip}")
            score += 2

        # Check against known scanner services
        # Reverse DNS is the address owner's to write, so a scanner's name there is
        # shown but lowers nothing (it was a substring match, too).
        rdns = self._reverse_dns(scanner_ip)
        if rdns:
            name = rdns.lower().rstrip('.')
            for scanner_domain in KNOWN_SCANNER_IPS_DOMAINS:
                if name == scanner_domain or name.endswith('.' + scanner_domain):
                    reasoning.append(f"Reverse DNS names a scanner service: {rdns}")
                    break

        # Check scan pattern
        if ports:
            # Sequential ports = systematic scan
            sorted_ports = sorted(ports)
            sequential = sum(1 for i in range(len(sorted_ports)-1)
                           if sorted_ports[i+1] - sorted_ports[i] == 1)
            if sequential > len(ports) * 0.5:
                reasoning.append("Sequential port pattern — systematic scan")
                score += 1
            # Common service ports = service discovery
            common_ports = {21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 993, 995, 3306, 3389, 5432, 8080, 8443}
            common_hit = len(set(ports) & common_ports)
            if common_hit > len(ports) * 0.7:
                reasoning.append("Targeting common service ports — service discovery scan")
                score += 1

        # Volume matters
        if port_count > 100:
            reasoning.append(f"Very aggressive scan: {port_count} ports")
            score += 2
        elif port_count > 30:
            reasoning.append(f"Moderate scan: {port_count} ports")
            score += 1

        if score >= 3:
            verdict = AlertVerdict.VERIFIED_THREAT
            summary = "Confirmed port scan — likely reconnaissance"
        elif score >= 1:
            verdict = AlertVerdict.LIKELY_THREAT
            summary = "Probable port scan activity"
        elif score >= 0:
            verdict = AlertVerdict.INCONCLUSIVE
            summary = "Could be scanning or legitimate service discovery"
        else:
            verdict = AlertVerdict.LIKELY_FALSE_POSITIVE
            summary = "Known scanner service or benign network discovery"

        return {'verdict': verdict, 'confidence': min(abs(score)/4, 1.0),
                'reasoning': reasoning, 'summary': summary}

    # ═══════════════════════════════════════════════════════════════
    # BRUTE FORCE
    # ═══════════════════════════════════════════════════════════════
    def _verify_brute_force(self, alert, evidence):
        reasoning = []
        score = 0

        attacker_ip = evidence.get('attacker_ip', alert.src_ip)
        service = evidence.get('target_service', '')
        attempts = evidence.get('failed_attempts', 0)

        # External attacker = more serious
        if not self._is_local_ip(attacker_ip):
            reasoning.append(f"External source: {attacker_ip}")
            score += 2
        else:
            reasoning.append(f"Local network source: {attacker_ip}")
            score += 1

        # Check threat intel
        if self.threat_intel:
            ti_result = self.threat_intel.check_ip(attacker_ip)
            if ti_result:
                reasoning.append(f"Source IP in threat feed: {ti_result['category']}")
                score += 2

        # Volume
        if attempts > 50:
            reasoning.append(f"Very high volume: {attempts} attempts")
            score += 2
        elif attempts > 20:
            reasoning.append(f"Moderate volume: {attempts} attempts")
            score += 1

        # Target service context
        high_value_services = {'SSH', 'RDP', 'SMB', 'MSSQL', 'MySQL', 'PostgreSQL'}
        if service in high_value_services:
            reasoning.append(f"Targeting high-value service: {service}")
            score += 1

        if score >= 4:
            verdict = AlertVerdict.VERIFIED_THREAT
            summary = "Confirmed brute force attack"
        elif score >= 2:
            verdict = AlertVerdict.LIKELY_THREAT
            summary = "Probable brute force attempt"
        else:
            verdict = AlertVerdict.INCONCLUSIVE
            summary = "Failed connections detected — could be misconfiguration"

        return {'verdict': verdict, 'confidence': min(score/5, 1.0),
                'reasoning': reasoning, 'summary': summary}

    # ═══════════════════════════════════════════════════════════════
    # DATA EXFILTRATION
    # ═══════════════════════════════════════════════════════════════
    def _program_signature(self, evidence, process, alert=None):
        """
        What the process verifier found of the program an alert names, or None
        when it cannot be checked (no verifier, no process, the process gone,
        signature checks turned off): its 'signature' ('valid', 'does not
        verify' or 'none'), 'publisher', whether that publisher is 'trusted',
        and whether the verifier called the file 'malicious'. It hashes the
        file and runs PowerShell, so only for rules the app verifies in its
        deferred queue (app._SLOW_VERIFY_RULES), never on the packet path.

        The program is the pid in the evidence. An alert without one gives
        alert, and its own connection is looked up among the capture's recent
        ones; that counts only while the connection is still the named
        program's, since Windows soon reuses a port for another.
        """
        if not self.process_verifier or not process or process == 'Unknown':
            return None
        pid = evidence.get('pid') or None
        if not (isinstance(pid, int) and pid > 0):
            pid = None
            if alert is not None:
                pid = self._pid_for_connection(alert, process)
                if pid is None:
                    return None
        try:
            result = self.process_verifier.verify_process(process_name=process, pid=pid)
        except Exception as e:
            logger.debug("Program check for %s failed: %s", process, e)
            return None
        checks = result.get('checks') or {}
        sig = checks.get('digital_signature')
        if not sig or sig.get('skipped'):
            return None
        publisher = _common_name(sig.get('publisher', ''))
        signature = ('valid' if sig.get('valid') else
                     'does not verify' if sig.get('signed') else 'none')
        evidence['program_check'] = {
            'verdict': result.get('verdict', ''),
            'signed_by': publisher if sig.get('valid') else '',
            'signature': signature,
            'summary': result.get('summary', ''),
        }
        return {'signature': signature, 'publisher': publisher,
                'trusted': bool(sig.get('valid') and checks.get('trusted_publisher')),
                'malicious': result.get('verdict') == 'MALICIOUS',
                'summary': result.get('summary', '')}

    @staticmethod
    def _pid_for_connection(alert, process):
        """The pid at this PC's end of an alert's connection, if the capture
        still has that connection as the named program's; else None."""
        try:
            from src.capture import process_for_connection
        except Exception as e:
            logger.debug("No connection table: %s", e)
            return None
        for local_port, remote in ((alert.src_port, alert.dst_ip),
                                   (alert.dst_port, alert.src_ip)):
            if not (local_port and remote):
                continue
            try:
                found = process_for_connection(local_port, remote)
            except Exception as e:
                logger.debug("Connection lookup failed: %s", e)
                continue
            if found and found[1] and str(found[0]).lower() == process.lower():
                return found[1]
        return None

    def _exfil_program(self, evidence, process):
        """
        The uploading program's signature, through the process verifier: a
        reason and a score, or None when it cannot be checked (no verifier, no
        process, or the process gone). Run off the packet path: DATA-EXFIL is
        verified in the app's deferred queue.
        """
        program = self._program_signature(evidence, process)
        if program is None:
            return None
        publisher = program['publisher']
        if program['malicious']:
            return {'score': 3, 'reason': f"{process} failed its checks: "
                                          f"{program['summary']}"}
        if program['trusted']:
            return {'score': -2, 'vouches': True,
                    'reason': f"Sent by {process}, signed by {publisher}"}
        if program['signature'] == 'valid':
            return {'score': -1, 'vouches': True,
                    'reason': f"Sent by {process}, signed by {publisher} "
                              f"(a publisher NetSentinel does not list)"}
        if program['signature'] == 'does not verify':
            return {'score': 3, 'reason': f"{process} carries a signature that does not "
                                          f"verify: forged or tampered"}
        return {'score': 1, 'reason': f"{process} is not signed"}

    def _verify_data_exfil(self, alert, evidence, ids_engine):
        reasoning = []
        score = 0

        dst_ip = evidence.get('destination_ip', alert.dst_ip)
        mb = evidence.get('megabytes_transferred', 0)
        process = evidence.get('process', '')

        # Only names that vouch for the address may lower the score: a DNS answer
        # to a query this side sent, or a TLS name inside its owner's ranges. One
        # handshake naming drive.google.com used to make malware's upload to its
        # own server a known transfer service (-3) on a cloud (-2).
        dst_domains, claimed = set(), set()
        if ids_engine:
            vouch = getattr(ids_engine, '_vouched_domains_for_ip', None)
            dst_domains = set(vouch(dst_ip) if vouch else ids_engine._get_domains_for_ip(dst_ip))
            claimed = set(ids_engine._get_domains_for_ip(dst_ip)) - dst_domains
        else:
            # No live engine (offline review): the evidence's names are all there is.
            ev_domains = evidence.get('destination_domains', [])
            if ev_domains and ev_domains != ['No domain — direct IP']:
                dst_domains = set(ev_domains)

        # A name anyone can have (a CloudFront endpoint, a storage account, a
        # file on Discord's CDN) says nothing about who receives the upload.
        anyones = sorted(d for d in dst_domains if tenant_named_suffix(d))
        providers = sorted(d for d in dst_domains if not tenant_named_suffix(d))
        if anyones:
            reasoning.append(
                f"{anyones[0]} is a name anyone can have under "
                f"{tenant_named_suffix(anyones[0])}: it says nothing about who "
                f"receives the upload")

        is_known_service = False
        for domain in providers:
            for known in KNOWN_TRANSFER_SERVICES:
                if domain == known or domain.endswith('.' + known):
                    is_known_service = True
                    reasoning.append(f"Destination is known service: {domain}")
                    break
            if is_known_service:
                break

        if self.net_env and any(self.net_env.is_known_cloud_domain(d) for d in providers):
            reasoning.append("Destination is recognized cloud/CDN provider")
            score -= 2

        if is_known_service:
            score -= 3

        if not dst_domains and claimed:
            reasoning.append("Named only by the client's TLS handshake "
                             f"({', '.join(sorted(claimed)[:3])}), which proves nothing")
        elif not dst_domains:
            reasoning.append("No domain associated with destination — direct IP transfer")
            score += 2

        # Process context: the program's signature where it can be checked, its
        # name only where it cannot. A name proves nothing; malware borrows them.
        program = self._exfil_program(evidence, process)
        vouched = False
        if process.lower() in UPLOAD_TOOLS:
            reasoning.append(f"Sent by {process}, a general-purpose tool attackers upload "
                             f"with, so its signature says nothing about the upload")
            score += 1
        elif program is not None:
            vouched = bool(program.get('vouches'))
            reasoning.append(program['reason'])
            score += program['score']
        elif process.lower() in KNOWN_TRANSFER_PROCESSES:
            reasoning.append(f"Transfer by known application: {process} (by name; "
                             f"its signature could not be checked)")
            score -= 2

        # The pair's own history (src/upload_history.py). A known pair is only
        # reported past four times its biggest day, or the first day it passes
        # one of that module's marks, which is itself worth noting.
        if evidence.get('first_large_upload') is False:
            usual = evidence.get('usual_daily_max_mb', 0)
            level = evidence.get('threshold_mb') or 0
            if 0 < level < GROWTH * usual:
                past = f"its first day past {level:.0f} MB here (its biggest was {usual} MB)"
            else:
                past = f"past four times its biggest day ({usual} MB)"
            reasoning.append(
                f"{process or 'This program'} uploads here regularly ("
                f"{evidence.get('days_with_uploads', 0)} of the last 30 days), but today is "
                f"{past}")
            score += 1
        elif evidence.get('first_large_upload'):
            reasoning.append("The first large upload from this program to this "
                             "destination in 30 days")

        # Volume context, for a day. Before the per-day history, uploads were
        # judged per burst and +1 at 200 MB, which a day of Tailscale passed
        # three days in four.
        if mb > 5000:
            reasoning.append(f"Very large upload: {mb:.0f} MB today")
            score += 2
        elif mb > 1000:
            reasoning.append(f"Large upload: {mb:.0f} MB today")
            score += 1

        # Check threat intel on destination
        if self.threat_intel:
            ti_result = self.threat_intel.check_ip(dst_ip)
            if ti_result:
                reasoning.append(f"Destination in threat feed: {ti_result['category']}")
                score += 3

        # Where an upload goes is the sender's to choose, and an attacker's own
        # Dropbox or Google Drive account has the service's name; a program's
        # name is the sender's to choose too. Neither takes an upload to LOW
        # (it used to be a false positive on the name alone, whatever sent
        # it): only a program whose signature verifies, and that is not a
        # general-purpose tool, can be lowered.
        if score < 0 and not vouched:
            reasoning.append("Not lowered: nothing checked vouches for the program that "
                             "sent this, and a destination's name is anyone's to use")
            score = 0

        if score <= -3:
            verdict = AlertVerdict.FALSE_POSITIVE
            summary = "Transfer is to a known legitimate service"
        elif score <= -1:
            verdict = AlertVerdict.LIKELY_FALSE_POSITIVE
            summary = "Transfer appears to be normal application activity"
        elif score <= 1:
            verdict = AlertVerdict.INCONCLUSIVE
            summary = "Large transfer detected — unable to confirm intent"
        elif score <= 3:
            verdict = AlertVerdict.LIKELY_THREAT
            summary = "Suspicious large transfer to unrecognized destination"
        else:
            verdict = AlertVerdict.VERIFIED_THREAT
            summary = "Data exfiltration indicators confirmed"

        return {'verdict': verdict, 'confidence': min(abs(score)/5, 1.0),
                'reasoning': reasoning, 'summary': summary}

    # ═══════════════════════════════════════════════════════════════
    # DNS TUNNELING
    # ═══════════════════════════════════════════════════════════════
    def _verify_dns_tunnel(self, alert, evidence):
        reasoning = []
        score = 0

        query = evidence.get('full_query', '')
        entropy = evidence.get('subdomain_entropy', 0)
        query_len = evidence.get('query_length', 0)

        # Check if parent domain is known cloud
        parts = query.split('.')
        subdomain = parts[0] if parts else ''
        parent = '.'.join(parts[-2:]) if len(parts) >= 2 else ''
        parent_is_cloud = bool(self.net_env and self.net_env.is_known_cloud_domain(parent))

        # Check if it matches known CDN patterns: hash-shaped labels only under a
        # known cloud domain (elsewhere they look like a tunnel), and a word
        # label only when it is everything left of the registered domain. The
        # first label is the sender's to choose: 52 hex characters under one
        # domain were HIGH, and "[LIKELY SAFE]" LOW with "v1." in front.
        from src.public_suffix import registrable_domain
        name = query.lower().strip('.')
        registered = registrable_domain(name) or ''
        left_of_it = name[:-len(registered) - 1] if registered and name != registered else ''
        patterns = (CDN_SUBDOMAIN_PATTERNS if left_of_it == subdomain.lower() else []) \
            + (CDN_HASH_PATTERNS if parent_is_cloud else [])
        for pattern in patterns:
            if re.search(pattern, subdomain, re.IGNORECASE):
                reasoning.append(f"Subdomain matches CDN/cache pattern: {pattern}")
                score -= 2
                break

        if parent_is_cloud:
            reasoning.append(f"Parent domain is known cloud service: {parent}")
            score -= 2

        # Entropy analysis
        if entropy > 4.5:
            reasoning.append(f"Very high subdomain entropy: {entropy:.2f}")
            score += 2
        elif entropy > 3.8:
            reasoning.append(f"Elevated subdomain entropy: {entropy:.2f}")
            score += 1

        # Length analysis
        if query_len > 100:
            reasoning.append(f"Extremely long query: {query_len} chars")
            score += 2
        elif query_len > 70:
            reasoning.append(f"Very long query: {query_len} chars")
            score += 1

        if score >= 3:
            verdict = AlertVerdict.VERIFIED_THREAT
            summary = "Strong DNS tunneling indicators"
        elif score >= 1:
            verdict = AlertVerdict.LIKELY_THREAT
            summary = "Suspicious DNS query pattern"
        elif score >= 0:
            verdict = AlertVerdict.INCONCLUSIVE
            summary = "Unusual DNS query — could be CDN or tunneling"
        else:
            verdict = AlertVerdict.LIKELY_FALSE_POSITIVE
            summary = "Query matches known CDN/cloud patterns"

        return {'verdict': verdict, 'confidence': min(abs(score)/4, 1.0),
                'reasoning': reasoning, 'summary': summary}

    # ═══════════════════════════════════════════════════════════════
    # SUSPICIOUS TLD
    # ═══════════════════════════════════════════════════════════════
    def _verify_suspicious_tld(self, alert, evidence):
        reasoning = []
        score = 0

        domain = evidence.get('full_query', '')
        tld = evidence.get('suspicious_tld', '')
        total_queries = evidence.get('total_queries_this_tld', 0)

        reasoning.append(f"Domain uses high-abuse TLD: {tld}")
        score += 1

        # Many queries to same TLD = more concerning
        if total_queries > 10:
            reasoning.append(f"{total_queries} queries to {tld} domains — pattern of access")
            score += 1
        elif total_queries == 1:
            reasoning.append("Single query — may be a one-off ad redirect")
            score -= 1

        # Check if domain looks auto-generated
        parts = domain.split('.')
        if parts and len(parts[0]) > 15:
            reasoning.append("Long domain label — possibly generated")
            score += 1

        if score >= 2:
            verdict = AlertVerdict.LIKELY_THREAT
            summary = "Domain on high-abuse TLD with suspicious characteristics"
        elif score >= 1:
            verdict = AlertVerdict.INCONCLUSIVE
            summary = "Suspicious TLD — could be legitimate or malicious"
        else:
            verdict = AlertVerdict.LIKELY_FALSE_POSITIVE
            summary = "Likely a one-off redirect or ad network domain"

        return {'verdict': verdict, 'confidence': min(abs(score)/3, 1.0),
                'reasoning': reasoning, 'summary': summary}

    # ═══════════════════════════════════════════════════════════════
    # DNS FLOOD
    # ═══════════════════════════════════════════════════════════════
    def _verify_dns_flood(self, alert, evidence):
        reasoning = []
        score = 0

        query_count = evidence.get('query_count', 0)
        unique_domains = evidence.get('unique_domains', 0)

        # Not by the program's name: chrome.exe, firefox.exe and three more were
        # -2 "generated by browser", which cancelled the +2 below for a burst
        # of mostly unique names, and a name is the sender's to choose. What
        # the lookups are decides, whoever sent them.

        # High unique domain ratio = DGA, low = just chatty app
        if isinstance(unique_domains, int) and query_count > 0:
            ratio = unique_domains / query_count
            if ratio > 0.8:
                reasoning.append("Most queries are to unique domains — possible DGA")
                score += 2
            else:
                reasoning.append("Many repeated queries — likely app polling behavior")
                score -= 1

        if score >= 2:
            verdict = AlertVerdict.LIKELY_THREAT
            summary = "High rate of unique DNS queries — possible DGA"
        elif score >= 0:
            verdict = AlertVerdict.INCONCLUSIVE
            summary = "Elevated DNS rate — monitoring"
        else:
            verdict = AlertVerdict.LIKELY_FALSE_POSITIVE
            summary = "Normal browser/application DNS activity"

        return {'verdict': verdict, 'confidence': min(abs(score)/3, 1.0),
                'reasoning': reasoning, 'summary': summary}

    # ═══════════════════════════════════════════════════════════════
    # ML ANOMALY
    # ═══════════════════════════════════════════════════════════════
    def _verify_ml_anomaly(self, alert, evidence):
        reasoning = []
        score = 0

        raw_score = evidence.get('anomaly_score', '0')
        # Handle both "0.2669" and "0.2669 (threshold: 0.25)" formats
        try:
            anomaly_score = float(str(raw_score).split()[0])
        except (ValueError, IndexError):
            anomaly_score = 0

        unusual = evidence.get('what_is_unusual', [])

        # Check if baseline is still learning
        if any('still learning' in str(item).lower() for item in unusual):
            reasoning.append("Baseline is still learning — low confidence in anomaly detection")
            score -= 2

        # Barely over threshold = low confidence. Read from config so this tracks
        # ml.alert_threshold instead of silently disagreeing with the ML engine.
        threshold = self.alert_threshold
        if anomaly_score < threshold * 1.5:
            reasoning.append(f"Score barely above threshold ({anomaly_score:.3f}) — marginal anomaly")
            score -= 1

        # Check if deviations match known benign patterns
        for item in unusual:
            item_lower = str(item).lower()
            if 'bandwidth' in item_lower and 'above' in item_lower:
                reasoning.append("Bandwidth spike — could be download, update, or streaming")
                score -= 1
            elif 'encrypted' in item_lower:
                reasoning.append("Change in encrypted traffic ratio — likely browsing pattern shift")
                score -= 1
            elif 'unique dest ports' in item_lower:
                reasoning.append("Port diversity change — normal for browsing sessions")
                score -= 1
            elif 'syn ratio' in item_lower and 'above' in item_lower:
                reasoning.append("Elevated SYN ratio — could indicate new connections or scanning")
                score += 1
            elif 'failed connection' in item_lower:
                reasoning.append("Connection failures elevated — potential scanning or service issues")
                score += 1

        # High anomaly score = more weight to ML
        if anomaly_score > 0.7:
            reasoning.append(f"Very high anomaly score: {anomaly_score:.2f}")
            score += 2
        elif anomaly_score > 0.4:
            reasoning.append(f"Moderate anomaly score: {anomaly_score:.2f}")
            score += 1

        if score >= 2:
            verdict = AlertVerdict.LIKELY_THREAT
            summary = "ML detected significant deviation with suspicious characteristics"
        elif score >= 0:
            verdict = AlertVerdict.INCONCLUSIVE
            summary = "Statistical anomaly — may be normal activity variation"
        else:
            verdict = AlertVerdict.LIKELY_FALSE_POSITIVE
            summary = "Deviations consistent with normal usage patterns"

        return {'verdict': verdict, 'confidence': min(abs(score)/4, 1.0),
                'reasoning': reasoning, 'summary': summary}

    # ═══════════════════════════════════════════════════════════════
    # IOC PROCESS
    # ═══════════════════════════════════════════════════════════════
    def _verify_ioc_process(self, alert, evidence, ids_engine=None):
        """Delegates to ProcessVerifier for deep process analysis."""
        if self.process_verifier:
            self.process_verifier.verify_alert(alert)
            pv = evidence.get('verification', {})
            pv_verdict = pv.get('verdict', '')

            from src.process_verify import Verdict
            if alert.rule_id == 'IOC-ACTIVE-THREAT':
                return self._verify_active_threat(evidence, pv, ids_engine)
            if pv_verdict == Verdict.VERIFIED_SAFE:
                return {'verdict': AlertVerdict.FALSE_POSITIVE, 'confidence': 0.9,
                        'reasoning': [pv.get('summary', 'Verified safe')],
                        'summary': pv.get('summary', '')}
            elif pv_verdict == Verdict.LIKELY_SAFE:
                return {'verdict': AlertVerdict.LIKELY_FALSE_POSITIVE, 'confidence': 0.7,
                        'reasoning': [pv.get('summary', 'Likely safe')],
                        'summary': pv.get('summary', '')}
            elif pv_verdict == Verdict.MALICIOUS:
                return {'verdict': AlertVerdict.VERIFIED_THREAT, 'confidence': 0.9,
                        'reasoning': [pv.get('summary', 'Malicious indicators')],
                        'summary': pv.get('summary', '')}
            elif pv_verdict == Verdict.SUSPICIOUS:
                return {'verdict': AlertVerdict.LIKELY_THREAT, 'confidence': 0.6,
                        'reasoning': [pv.get('summary', 'Suspicious indicators')],
                        'summary': pv.get('summary', '')}

        if alert.rule_id == 'IOC-ACTIVE-THREAT':
            return self._verify_active_threat(evidence, {}, ids_engine)
        return {'verdict': AlertVerdict.INCONCLUSIVE, 'confidence': 0.3,
                'reasoning': ['Could not fully verify process'],
                'summary': 'Process verification incomplete'}

    def _verify_active_threat(self, evidence, pv, ids_engine):
        """
        A connection open to a feed-listed address. It was judged like the
        rules about a program itself, by the program file's signature and
        folder, so rundll32.exe in System32 was "[FALSE POSITIVE]" LOW at 90%,
        and so were PowerShell, mshta and any browser. A signature says who
        made a program, not where it should connect: it is shown, and lowers
        nothing. A program that runs what it is handed gets no credit at all.
        Only what is known about the listing can lower this.
        """
        from src.process_verify import Verdict
        process = str(evidence.get('process') or '')
        pv_verdict, pv_summary = pv.get('verdict', ''), pv.get('summary', '')
        if pv_verdict in (Verdict.VERIFIED_SAFE, Verdict.LIKELY_SAFE):
            # The process verifier's own advice for a file that checks out is
            # "No action needed", which under this alert reads as an all-clear.
            pv['recommendation'] = ("The program's file is what it claims to be. That does "
                                    "not explain a connection to a listed address: find "
                                    "what it was running or was asked to open.")
        if pv_verdict == Verdict.MALICIOUS:
            return {'verdict': AlertVerdict.VERIFIED_THREAT, 'confidence': 0.9,
                    'reasoning': [pv_summary or 'Malicious indicators'],
                    'summary': pv_summary}
        if pv_verdict == Verdict.SUSPICIOUS:
            return {'verdict': AlertVerdict.LIKELY_THREAT, 'confidence': 0.6,
                    'reasoning': [pv_summary or 'Suspicious indicators'],
                    'summary': pv_summary}
        elsewhere = self._listing_about_someone_else(evidence, ids_engine)
        if elsewhere:
            return {'verdict': AlertVerdict.LIKELY_FALSE_POSITIVE, 'confidence': 0.6,
                    'reasoning': [elsewhere],
                    'summary': 'The listing is most likely about someone else at this address'}
        if process.lower() in CODE_RUNNERS:
            return {'verdict': AlertVerdict.LIKELY_THREAT, 'confidence': 0.7,
                    'reasoning': [f"{process} runs whatever script or code it is handed, so "
                                  f"its own signature says nothing about this connection"],
                    'summary': f'{process} is connected to a listed address: find what it '
                               f'is running'}
        if pv_verdict in (Verdict.VERIFIED_SAFE, Verdict.LIKELY_SAFE):
            return {'verdict': AlertVerdict.INCONCLUSIVE, 'confidence': 0.4,
                    'reasoning': [pv_summary or 'The program itself checks out',
                                  "That says who made the program, not where it should "
                                  "connect: the connection still needs explaining"],
                    'summary': 'A known program connected to a listed address'}
        return {'verdict': AlertVerdict.INCONCLUSIVE, 'confidence': 0.3,
                'reasoning': ['Could not fully verify process'],
                'summary': 'Process verification incomplete'}

    def _listing_about_someone_else(self, evidence, ids_engine):
        """
        Why a feed's entry for an open connection's address is likely not about
        that connection, in a sentence, or None. The same two cases the engine's
        rule for packets to a listed address does not alert on: a C2 listed
        with its port, reached on another port; and a list of attacking hosts
        naming a cloud's or CDN's shared address that this PC itself called.
        """
        remote = evidence.get('remote_ip', '')
        if not (self.threat_intel and remote):
            return None
        listed = self.threat_intel.check_ip(remote)
        if not listed:
            return None
        remote_port, local_port = evidence.get('remote_port'), evidence.get('local_port')
        ports = listed.get('ports')
        if ports and remote_port and remote_port not in ports:
            listed_ports = ', '.join(str(p) for p in sorted(ports))
            return (f"The feed lists {remote} for a service on port {listed_ports}; this "
                    f"connection is to port {remote_port}, which on a hosting provider is "
                    f"another tenant's service or the provider's own")
        called_from_here = bool(remote_port and local_port and remote_port < local_port)
        if listed.get('attacker_feed') and called_from_here and ids_engine is not None:
            ranges = getattr(ids_engine, 'cloud_ranges', None)
            provider = ranges.provider(remote) if ranges is not None else None
            if not provider and hasattr(ids_engine, 'edge_network'):
                provider = ids_engine.edge_network(remote)
            if provider:
                return (f"The feed is a list of hosts seen attacking, this PC made the "
                        f"connection, and {remote} is {provider}'s, shared by its "
                        f"customers: the listing is about someone else")
        return None

    # ═══════════════════════════════════════════════════════════════
    # ARP SPOOFING
    # ═══════════════════════════════════════════════════════════════
    def _verify_arp_spoof(self, alert, evidence):
        reasoning = []
        score = 2  # ARP spoofing is serious by default

        ip = evidence.get('ip_address', alert.src_ip)

        # Check if this is the gateway — most important
        if self.net_env and ip in self.net_env.gateways:
            reasoning.append("CRITICAL: ARP change on gateway IP — high risk of MITM")
            score += 2
        else:
            reasoning.append("ARP change on non-gateway device")

        # Check if this could be a DHCP reassignment
        reasoning.append("Note: MAC changes can occur during DHCP lease renewal or "
                         "device replacement — verify the new MAC belongs to a known device")

        return {'verdict': AlertVerdict.LIKELY_THREAT, 'confidence': min(score/4, 1.0),
                'reasoning': reasoning,
                'summary': 'ARP change detected — verify MAC belongs to expected device'}

    # ═══════════════════════════════════════════════════════════════
    # SYN/ICMP FLOOD
    # ═══════════════════════════════════════════════════════════════
    def _verify_flood(self, alert, evidence):
        reasoning = []
        score = 2  # Floods are inherently concerning

        src_ip = alert.src_ip
        sources = evidence.get('distinct_sources', 0)
        if alert.rule_id == 'SYN-FLOOD-TARGET':
            # The alert's source is only the last of many, often forged.
            reasoning.append(f"From {sources}{' or more' if evidence.get('sources_capped') else ''}"
                             " sources at once")
        elif not self._is_local_ip(src_ip):
            reasoning.append(f"External source: {src_ip}")
            score += 1
        else:
            reasoning.append(f"Local source: {src_ip} — could be compromised device")

        count = evidence.get('syn_count', 0) or evidence.get('icmp_count', 0)
        if count > 200:
            reasoning.append(f"Very high volume: {count} packets")
            score += 1

        return {'verdict': AlertVerdict.LIKELY_THREAT, 'confidence': min(score/4, 1.0),
                'reasoning': reasoning,
                'summary': 'Flood attack pattern detected'}

    # ═══════════════════════════════════════════════════════════════
    # THE GATEWAY'S OWN IDS/IPS (src/gateway_threats.py)
    # ═══════════════════════════════════════════════════════════════
    def _verify_gateway_threat(self, alert, evidence, ids_engine):
        """
        What the gateway matched, weighed with what NetSentinel knows of the
        address. A reputation list is a bad name, not an attack in this
        traffic; on a shared edge address (Cloudflare, Akamai, Fastly) the
        name is likely someone else's; and a reply to this side's own packet
        is not someone reaching in. An attack signature stays a likely threat.
        """
        reasoning = []
        score = 1
        remote = evidence.get('remote_ip', '')
        what = evidence.get('signature') or evidence.get('policy') or 'a signature'
        reasoning.append(f"The gateway's IPS matched {what} "
                         f"({evidence.get('gateway_action', 'action unknown')})")
        here = bool(evidence.get('started_here'))
        if here:
            program = evidence.get('program')
            reasoning.append("This PC opened the connection" + (f": {program}" if program else ""))
        shared = None
        if ids_engine is not None and remote:
            ranges = getattr(ids_engine, 'cloud_ranges', None)
            if ranges is not None and ranges.is_cdn(remote):
                shared = ranges.provider(remote)
            elif hasattr(ids_engine, 'edge_network'):
                shared = ids_engine.edge_network(remote)
        if evidence.get('reputation_list'):
            reasoning.append("A reputation list: the address has a bad name; no attack "
                             "pattern was matched in this traffic")
            score -= 1
            if shared:
                reasoning.append(f"{remote} is {shared}'s, shared by many of its customers: "
                                 f"the list's entry is likely about someone else")
                score -= 2
            if evidence.get('looks_like_a_reply'):
                reasoning.append("Most likely the reply to a packet this side sent first")
                score -= 1
        else:
            reasoning.append("An attack signature, not a list of addresses")
            score += 1
        if self.threat_intel and remote:
            listed = self.threat_intel.check_ip(remote)
            if listed and not listed.get('attacker_feed'):
                reasoning.append(f"Also in NetSentinel's feeds as {listed.get('category')}")
                score += 2
        if evidence.get('netsentinel_also_saw'):
            reasoning.append("NetSentinel saw this address too: "
                             + ', '.join(evidence['netsentinel_also_saw'][:3]))
        if score <= -2:
            verdict, summary = (AlertVerdict.LIKELY_FALSE_POSITIVE,
                                "A reputation-list hit on a shared address, most likely harmless")
        elif score <= 1:
            verdict, summary = (AlertVerdict.INCONCLUSIVE,
                                "Reported by the gateway; check what this side was doing")
        else:
            verdict, summary = (AlertVerdict.LIKELY_THREAT,
                                "A program on this PC did what the gateway matched" if here
                                else "The gateway matched an attack pattern")
        return {'verdict': verdict, 'confidence': min(abs(score) / 4, 1.0),
                'reasoning': reasoning, 'summary': summary}

    # ═══════════════════════════════════════════════════════════════
    # BAD PORT
    # ═══════════════════════════════════════════════════════════════
    def _verify_bad_port(self, alert, evidence):
        reasoning = []
        score = 1

        port = evidence.get('port', alert.dst_port)
        process = evidence.get('process', 'Unknown')

        reasoning.append(f"Connection to known malicious port {port}")

        # The program making the connection, by its signature through the
        # process verifier. It was by name: anything called chrome.exe,
        # firefox.exe, msedge.exe, svchost.exe, system or steam.exe was a
        # "known application", and this alert "[LIKELY SAFE]" LOW.
        if process and process != 'Unknown':
            runs_others_code = process.lower() in CODE_RUNNERS
            program = None if runs_others_code else \
                self._program_signature(evidence, process, alert)
            if runs_others_code:
                reasoning.append(f"Connection by {process}, which runs whatever it is "
                                 f"handed, so its signature says nothing about this")
                score += 1
            elif program is None:
                reasoning.append(f"Connection by: {process} (its signature could not be "
                                 f"checked, and a name proves nothing)")
                score += 1
            elif program['malicious'] or program['signature'] == 'does not verify':
                reasoning.append(f"Connection by {process}, which failed its checks: "
                                 f"{program['summary'] or 'its signature does not verify'}")
                score += 2
            elif program['trusted']:
                reasoning.append(f"Connection by known application: {process}, signed by "
                                 f"{program['publisher']}")
                score -= 1
            elif program['signature'] == 'valid':
                reasoning.append(f"Connection by: {process}, signed by "
                                 f"{program['publisher']} (a publisher NetSentinel does "
                                 f"not list)")
                score += 1
            else:
                reasoning.append(f"Connection by: {process}, which is not signed")
                score += 1

        if score >= 2:
            verdict = AlertVerdict.LIKELY_THREAT
            summary = "Suspicious port connection by unrecognized process"
        elif score >= 1:
            verdict = AlertVerdict.INCONCLUSIVE
            summary = "Known bad port — verify the connecting process"
        else:
            verdict = AlertVerdict.LIKELY_FALSE_POSITIVE
            summary = "Known application using coincidental port number"

        return {'verdict': verdict, 'confidence': min(abs(score)/3, 1.0),
                'reasoning': reasoning, 'summary': summary}

    # ═══════════════════════════════════════════════════════════════
    # BLACKLIST
    # ═══════════════════════════════════════════════════════════════
    def _verify_blacklist(self, alert, evidence):
        reasoning = ["IP matches user-configured blacklist"]
        return {'verdict': AlertVerdict.LIKELY_THREAT, 'confidence': 0.8,
                'reasoning': reasoning,
                'summary': 'User-blacklisted IP — you added this to the blocklist'}

    # ═══════════════════════════════════════════════════════════════
    # FORENSICS: INSECURE SERVICE
    # ═══════════════════════════════════════════════════════════════
    def _verify_insecure_service(self, alert, evidence):
        reasoning = []
        score = 0

        service = evidence.get('service', '')
        port = evidence.get('port', alert.dst_port) or alert.dst_port or 0
        packets = evidence.get('packets_observed', 0)
        bytes_xfer = evidence.get('bytes_transferred', 0)
        dst_ip = alert.dst_ip or ''

        # HTTP on port 80 — check if this is just a redirect
        if service == 'HTTP' or port == 80:
            # Check if same IP also has HTTPS (strong redirect signal)
            has_https = evidence.get('has_https', False)
            if has_https:
                reasoning.append("Server also serves HTTPS — HTTP traffic is redirect")
                score -= 3

            # Small traffic = likely just HTTP→HTTPS redirect
            if bytes_xfer < 2000 and packets < 10:
                reasoning.append(f"Only {bytes_xfer} bytes / {packets} packets — "
                                f"likely an HTTP→HTTPS redirect, not active HTTP usage")
                score -= 3
            elif bytes_xfer < 10000 and has_https:
                reasoning.append("Minimal HTTP alongside HTTPS — redirect traffic")
                score -= 2
            else:
                reasoning.append(f"Sustained HTTP traffic: {bytes_xfer:,} bytes, {packets} packets")
                score += 1

            # A cloud name in the destination's reverse DNS is shown only: the
            # address's owner writes it.
            if self.net_env and dst_ip:
                rdns = self._reverse_dns(dst_ip)
                if rdns and self.net_env.is_known_cloud_domain(rdns):
                    reasoning.append(f"Reverse DNS names a cloud service ({rdns})")

        # CRITICAL services (FTP, Telnet, VNC, Redis, MongoDB)
        elif port in (21, 23, 5900, 6379, 27017, 9200):
            reasoning.append(f"{service} is a critically insecure protocol")
            score += 3
            if packets > 20:
                reasoning.append(f"Active session: {packets} packets, {bytes_xfer:,} bytes")
                score += 1

        # Databases
        elif port in (1433, 3306, 5432, 1521):
            reasoning.append(f"Unencrypted database connection ({service})")
            score += 2

        # Industrial/SCADA
        elif port in (502, 47808):
            reasoning.append(f"Industrial protocol ({service}) — zero authentication")
            score += 3

        # Everything else
        else:
            reasoning.append(f"Unencrypted {service} service on port {port}")
            score += 1

        if score >= 3:
            verdict = AlertVerdict.VERIFIED_THREAT
            summary = f"Active unencrypted {service} — data is exposed"
        elif score >= 1:
            verdict = AlertVerdict.LIKELY_THREAT
            summary = f"Unencrypted {service} in use"
        elif score >= 0:
            verdict = AlertVerdict.INCONCLUSIVE
            summary = f"Minimal {service} traffic — may be benign"
        else:
            verdict = AlertVerdict.LIKELY_FALSE_POSITIVE
            summary = "Likely HTTP→HTTPS redirect, not active insecure usage"

        return {'verdict': verdict, 'confidence': min(abs(score)/4, 1.0),
                'reasoning': reasoning, 'summary': summary}

    # ═══════════════════════════════════════════════════════════════
    # FORENSICS: CREDENTIAL EXPOSURE
    # ═══════════════════════════════════════════════════════════════
    def _verify_credential_exposure(self, alert, evidence):
        reasoning = []
        protocol = evidence.get('protocol', '')
        cred_type = evidence.get('credential_type', '')

        # Forensics rates an updater's hashed login LOW, and confirming it here
        # raised it to "[CONFIRMED]" HIGH: ESET's hourly update check, every hour.
        if '(Update Service)' in protocol:
            return {'verdict': AlertVerdict.LIKELY_FALSE_POSITIVE, 'confidence': 0.8,
                    'reasoning': [f"{protocol}: a hashed login an updater sends by design"],
                    'summary': 'Update service login, hashed, by design'}
        # A vendor's own upload key (forensics.VENDOR_TOKEN_SERVICES): nothing of
        # the owner's is exposed, and confirming it made AMD's telemetry CRITICAL.
        if '(Vendor Telemetry)' in protocol:
            return {'verdict': AlertVerdict.LIKELY_FALSE_POSITIVE, 'confidence': 0.8,
                    'reasoning': [f"{protocol}: the vendor's own key, sent by design, "
                                  "not a login of yours"],
                    'summary': 'Vendor telemetry key, by design'}
        # SNMP's default community is no secret. Sending it is a scan or a
        # monitoring tool; a device answering to it is the exposure.
        if '(Default Community)' in protocol:
            if (evidence.get('extra') or {}).get('answered'):
                return {'verdict': AlertVerdict.VERIFIED_THREAT, 'confidence': 0.9,
                        'reasoning': ["The device answered a request made with SNMP's "
                                      "default community",
                                      "Anyone who can reach it can read it the same way"],
                        'summary': 'Device accepts the default SNMP community'}
            return {'verdict': AlertVerdict.INCONCLUSIVE, 'confidence': 0.4,
                    'reasoning': ["SNMP's default community, sent to find devices that "
                                  "accept it",
                                  "No secret is exposed; a device that answers is its own alert"],
                    'summary': 'Default SNMP community sent: a scan or a monitoring tool'}
        if 'digest' in cred_type.lower() or 'hash' in cred_type.lower():
            return {'verdict': AlertVerdict.LIKELY_THREAT, 'confidence': 0.7,
                    'reasoning': [f"Hashed {protocol} {cred_type} captured from network traffic",
                                  "Not readable, but a weak password can be guessed from it"],
                    'summary': f"{protocol}: hashed credential exposed"}

        # Credentials in plaintext are always serious
        reasoning.append(f"Plaintext {protocol} {cred_type} captured from network traffic")
        reasoning.append("Anyone on the same network segment could have intercepted this")

        return {'verdict': AlertVerdict.VERIFIED_THREAT, 'confidence': 0.95,
                'reasoning': reasoning,
                'summary': f"Confirmed: {protocol} credential transmitted in plaintext"}

    # ═══════════════════════════════════════════════════════════════
    # FORENSICS: SENSITIVE DATA
    # ═══════════════════════════════════════════════════════════════
    # Forensics' findings, by what they say about an attack. Every kind used to be
    # "LIKELY THREAT 70%", a server's version banner as much as a stolen cookie,
    # so the label said nothing.
    _SENSITIVE_CRITICAL = {'Private Key', 'Credit Card', 'SSN', 'Modbus WRITE',
                           'BACnet WRITE', 'BACnet RESET', 'SMBv1', 'VNC Session',
                           'Parking Card Data (PCI-DSS Violation)'}
    # Readable by anyone on the path, or an attack in the request itself.
    _SENSITIVE_EXPOSED = {'Session Cookie', 'Redis No Auth', 'HTTP Attack Pattern'}
    # What a device or protocol is, not something done to it: worth knowing, and
    # no sign of an attack on its own.
    _SENSITIVE_OBSERVED = {'HTTP Server Info', 'BACnet Discovery', 'BACnet',
                           'Modbus/SCADA', 'MQTT/IoT', 'rsync', 'Elasticsearch',
                           'Network Printer', 'Parking System Heartbeat',
                           'Scripted HTTP Client', 'Missing User Agent'}

    def _verify_sensitive_data(self, alert, evidence):
        data_type = evidence.get('data_type', '')
        severity = str(getattr(alert.severity, 'name', alert.severity)).upper()

        if data_type in self._SENSITIVE_CRITICAL:
            return {'verdict': AlertVerdict.VERIFIED_THREAT, 'confidence': 0.9,
                    'reasoning': [f"Critical sensitive data: {data_type}"],
                    'summary': f"Confirmed: {data_type} detected in unencrypted traffic"}
        if data_type in self._SENSITIVE_EXPOSED:
            return {'verdict': AlertVerdict.LIKELY_THREAT, 'confidence': 0.7,
                    'reasoning': [f"Exposed in transit: {data_type}"],
                    'summary': f"{data_type} found in network traffic"}
        if data_type == 'Suspicious User Agent':
            # Forensics rates a known attack tool's or malware's agent CRITICAL; the
            # rest are uncommon clients, a headless browser driven by a test as often
            # as anything worse.
            if severity == 'CRITICAL':
                return {'verdict': AlertVerdict.LIKELY_THREAT, 'confidence': 0.8,
                        'reasoning': ["User agent of a known attack tool or malware"],
                        'summary': 'Attack tool or malware user agent'}
            return {'verdict': AlertVerdict.INCONCLUSIVE, 'confidence': 0.4,
                    'reasoning': ["Uncommon HTTP client, often automation or a headless "
                                  "browser"],
                    'summary': 'Uncommon HTTP client: check which program sent it'}
        if data_type in self._SENSITIVE_OBSERVED:
            return {'verdict': AlertVerdict.INCONCLUSIVE, 'confidence': 0.3,
                    'reasoning': [f"Observed, not an attack in itself: {data_type}"],
                    'summary': f"{data_type} seen in network traffic"}
        return {'verdict': AlertVerdict.INCONCLUSIVE, 'confidence': 0.5,
                'reasoning': [f"No specific check for {data_type or 'this finding'}"],
                'summary': f"{data_type or 'Sensitive data'} found in network traffic"}

    # ═══════════════════════════════════════════════════════════════
    # IOC NETWORK (TOR, DGA, DoH)
    # ═══════════════════════════════════════════════════════════════
    def _verify_ioc_network(self, alert, evidence):
        reasoning = []
        rule = alert.rule_id

        if rule == 'IOC-TOR':
            reasoning.append("Connection to TOR-associated port detected")
            # Check if Tor Browser is a known installed app
            process = evidence.get('process', '')
            if 'firefox' in process.lower() or 'tor' in process.lower():
                reasoning.append("May be intentional Tor Browser usage")
                return {'verdict': AlertVerdict.INCONCLUSIVE, 'confidence': 0.5,
                        'reasoning': reasoning,
                        'summary': 'TOR connection — verify if intentional'}
            return {'verdict': AlertVerdict.LIKELY_THREAT, 'confidence': 0.7,
                    'reasoning': reasoning,
                    'summary': 'TOR connection from non-browser process — suspicious'}

        elif rule == 'IOC-DGA':
            dga_count = evidence.get('total_dga_domains', 0)
            reasoning.append(f"{dga_count} high-entropy domains detected")
            if dga_count >= 10:
                return {'verdict': AlertVerdict.VERIFIED_THREAT, 'confidence': 0.9,
                        'reasoning': reasoning,
                        'summary': 'Strong DGA pattern — likely active malware'}
            return {'verdict': AlertVerdict.LIKELY_THREAT, 'confidence': 0.6,
                    'reasoning': reasoning,
                    'summary': 'Possible DGA activity detected'}

        elif rule == 'IOC-DOH-BYPASS':
            process = evidence.get('process', '')
            browsers = {'chrome.exe', 'firefox.exe', 'msedge.exe', 'brave.exe'}
            if process.lower() in browsers:
                reasoning.append(f"DoH by browser ({process}) — likely privacy feature")
                return {'verdict': AlertVerdict.FALSE_POSITIVE, 'confidence': 0.8,
                        'reasoning': reasoning,
                        'summary': 'Browser DoH — normal privacy feature'}
            reasoning.append(f"DoH by non-browser process: {process}")
            return {'verdict': AlertVerdict.LIKELY_THREAT, 'confidence': 0.6,
                    'reasoning': reasoning,
                    'summary': 'Non-browser process using DNS-over-HTTPS — investigate'}

        return {'verdict': AlertVerdict.INCONCLUSIVE, 'confidence': 0.3,
                'reasoning': ['IOC type not specifically verified'], 'summary': ''}

    # ═══════════════════════════════════════════════════════════════
    # ODD HOURS
    # ═══════════════════════════════════════════════════════════════
    def _verify_odd_hours(self, alert, evidence):
        reasoning = []
        process = evidence.get('process', '')

        # Many legitimate things happen at night
        background_procs = {'svchost.exe', 'windowsupdate', 'onedrive.exe', 'dropbox.exe',
                            'steam.exe', 'msedge.exe', 'chrome.exe', 'backblaze.exe',
                            'crashpad_handler.exe', 'system', 'bits'}
        if process.lower() in background_procs:
            reasoning.append(f"Background process active at night: {process}")
            return {'verdict': AlertVerdict.LIKELY_FALSE_POSITIVE, 'confidence': 0.7,
                    'reasoning': reasoning,
                    'summary': 'Normal background activity (updates, sync, etc.)'}

        reasoning.append("Network activity during unusual hours from non-background process")
        return {'verdict': AlertVerdict.INCONCLUSIVE, 'confidence': 0.4,
                'reasoning': reasoning,
                'summary': 'Off-hours activity — verify if expected'}

    def _verify_remote_service(self, alert, evidence):
        # The service is a real one, run by its maker: nothing on the wire says
        # whether someone here started it or an intruder did. Only a person can.
        service = evidence.get('service', 'the service')
        reasoning = [
            f"First use of {service} ({evidence.get('kind', '')}) by this device, from "
            f"{evidence.get('seen_in', '')} naming {evidence.get('host_name', '')}",
            "The service itself is legitimate; who started it decides what this is",
        ]
        return {'verdict': AlertVerdict.INCONCLUSIVE, 'confidence': 0.4,
                'reasoning': reasoning,
                'summary': f"Ask who uses this device whether they set up {service}"}

    # ═══════════════════════════════════════════════════════════════
    # DEFAULT
    # ═══════════════════════════════════════════════════════════════
    def _default_verdict(self, alert, evidence):
        return {'verdict': AlertVerdict.INCONCLUSIVE, 'confidence': 0.3,
                'reasoning': ['No specific verification available for this alert type'],
                'summary': 'Alert requires manual review'}

    # ═══════════════════════════════════════════════════════════════
    # HELPERS
    # ═══════════════════════════════════════════════════════════════

    def _reverse_dns_state(self, ip):
        """('found', name), ('none', None) for a finished lookup with no record,
        ('pending', None) while one runs, ('off', None) when reverse DNS is off."""
        if not self.reverse_dns or not ip:
            return 'off', None
        cached = self._rdns_cache.get(ip)
        name = self._reverse_dns(ip)
        if name:
            return 'found', name
        if cached is not None and time.time() - cached[1] < self._rdns_ttl:
            return 'none', None
        return 'pending', None

    def _reverse_dns(self, ip):
        """
        Non-blocking reverse DNS. None, and nothing asked, while
        verification.reverse_dns is off.

        Returns the cached hostname if we have one, otherwise schedules a lookup in
        the background and returns None immediately.

        socket.gethostbyaddr() has no timeout parameter and honours the resolver's,
        which can be many seconds. Most verification runs synchronously on the packet
        worker, so a single unresolvable address used to stall the entire capture
        pipeline — measured at 12 seconds for one call against an unreachable
        resolver. Enrichment is best-effort: an alert that misses a hostname on its
        first occurrence is fine, a sensor that goes deaf is not.
        """
        if not ip or not getattr(self, 'reverse_dns', False):
            return None
        now = time.time()
        cached = self._rdns_cache.get(ip)
        if cached is not None:
            hostname, cached_at = cached
            if now - cached_at < self._rdns_ttl:
                return hostname

        self._schedule_rdns(ip)
        return cached[0] if cached else None

    def _schedule_rdns(self, ip):
        """Queue a background reverse lookup, at most one in flight per address."""
        with self._rdns_lock:
            if ip in self._rdns_pending or len(self._rdns_pending) >= 32:
                return
            self._rdns_pending.add(ip)

        def _lookup():
            try:
                hostname = socket.gethostbyaddr(ip)[0]
            except (TimeoutError, OSError):
                hostname = None
            self._rdns_cache[ip] = (hostname, time.time())
            if len(self._rdns_cache) > 4096:
                for stale in list(self._rdns_cache)[:1024]:
                    self._rdns_cache.pop(stale, None)
            with self._rdns_lock:
                self._rdns_pending.discard(ip)

        threading.Thread(target=_lookup, daemon=True,
                         name=f"rdns-{ip}").start()

    def _is_local_ip(self, ip):
        """Check if IP is on local network."""
        try:
            import ipaddress
            addr = ipaddress.ip_address(ip)
            return addr.is_private
        except (ValueError, TypeError):
            return False

    def get_stats(self):
        return dict(self.stats)

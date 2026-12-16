"""
File scans: secrets hidden in URLs and password exports, the secret shapes
added in 1.9, Windows leaks, high-entropy strings, and internal names.

Every secret here is made up at run time, so nothing in this file is, or
looks like, a real credential in the source.
"""

import base64
import io
import json
import os
import random
import re
import string
import sys
import time
import unittest
import zipfile
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(1, os.path.dirname(os.path.abspath(__file__)))  # tests/, for _test_support

import _test_support  # noqa: E402,F401

from src import file_scan  # noqa: E402

ALNUM = string.ascii_letters + string.digits
URLSAFE = ALNUM + '_-'
HEX = '0123456789abcdef'
B = chr(92)   # a backslash, so UNC paths read the same here as in a file


def rand(n, alphabet=ALNUM, seed=None):
    rng = random.Random(f'{seed}-{n}-{alphabet[:3]}')
    return ''.join(rng.choice(alphabet) for _ in range(n))


def guid(seed):
    h = rand(32, HEX, seed)
    return f'{h[:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:]}'


def scan(text, name='notes.txt', **options):
    data = text if isinstance(text, bytes) else text.encode('utf-8')
    if options:
        return file_scan.scan_bytes(name, data, file_scan.ScanOptions(**options))
    return file_scan.scan_bytes(name, data)


def kinds(result):
    return [s['kind'] for s in result['secrets']]


class TestUrlsKeepNoSecrets(unittest.TestCase):
    """H2: URL indicators kept every token but user:password."""

    def assertHidden(self, result, *raw):
        dumped = json.dumps(result)
        for value in raw:
            self.assertNotIn(value, dumped)

    def test_query_values_are_masked(self):
        key = rand(24, seed='q')
        jwt = 'eyJ' + rand(20, URLSAFE, 'h') + '.eyJ' + rand(30, URLSAFE, 'p') + '.' + rand(30, URLSAFE, 's')
        r = scan(f'GET https://api.example.com/v2/items?api_key={key}&access_token={jwt}&page=3\n')
        self.assertHidden(r, key, jwt[8:])
        (url,) = r['indicators']['url']
        self.assertTrue(url.startswith('https://api.example.com/v2/items?api_key='), url)
        self.assertTrue(url.endswith('&page=3'), url)

    def test_a_token_before_the_at_sign_is_masked(self):
        token = 'ghp_' + rand(36, seed='gh')
        r = scan(f'git clone https://{token}@github.com/acme/tools.git\n')
        self.assertHidden(r, token[4:])
        (url,) = r['indicators']['url']
        self.assertTrue(url.endswith('@github.com/acme/tools.git'), url)
        self.assertEqual(r['indicators']['email'], {})

    def test_webhook_urls_are_masked(self):
        slack_secret = rand(24, seed='sl')
        slack = ('https://hooks.slack.' + 'com/services/T' + rand(8, string.ascii_uppercase, 't') +
                 '/B' + rand(10, string.ascii_uppercase, 'b') + '/' + slack_secret)
        discord_secret = rand(68, URLSAFE, 'dc')
        discord = 'https://discord.' + 'com/api/webhooks/' + '123456789012345678/' + discord_secret
        bot_secret = 'AA' + rand(33, URLSAFE, 'tg')
        telegram = 'https://api.telegram.' + 'org/bot' + '123456789:' + bot_secret + '/sendMessage'
        teams_secret = rand(32, HEX, 'tm')
        teams = ('https://acme.webhook.office.' + 'com/webhookb2/' + guid(1) + '@' + guid(2) +
                 '/IncomingWebhook/' + teams_secret + '/' + guid(3))
        r = scan('\n'.join([slack, discord, telegram, teams]) + '\n')
        self.assertHidden(r, slack_secret, discord_secret, bot_secret, teams_secret, guid(3))
        hosts = sorted(u.split('/')[2] for u in r['indicators']['url'])
        self.assertEqual(hosts, ['acme.webhook.office.com', 'api.telegram.org', 'discord.com',
                                 'hooks.slack.com'])
        self.assertTrue({'slack_webhook', 'discord_webhook', 'telegram_bot_token'} <= set(kinds(r)))

    def test_only_discord_and_its_subdomains_get_the_webhook_cut(self):
        """
        Code scanning #7 and #8: endswith('discord.com') also matched
        evildiscord.com. The cut masks every segment from the token on, even
        plain ones, so the look-alike's 'readme' was hidden as a secret.
        """
        path = '/api/webhooks/123456789012345678/readme'
        segments = path.split('/')
        for host in ('discord.com', 'discordapp.com', 'canary.discord.com', 'ptb.discordapp.com'):
            with self.subTest(host=host):
                self.assertEqual(file_scan._webhook_cut(host, segments), 4)
                self.assertNotIn('readme', file_scan.mask_url(f'https://{host}{path}'))
        for host in ('evildiscord.com', 'evildiscordapp.com', 'discord.com.example.net'):
            with self.subTest(host=host):
                self.assertIsNone(file_scan._webhook_cut(host, segments))
                self.assertTrue(file_scan.mask_url(f'https://{host}{path}').endswith('/readme'))

    def test_a_token_on_a_discord_look_alike_is_still_masked(self):
        """Leaving the cut off a look-alike must not leave its token in the clear."""
        secret = rand(68, URLSAFE, 'evil')
        url = 'https://evildiscord.' + 'com/api/webhooks/123456789012345678/' + secret
        self.assertNotIn(secret, file_scan.mask_url(url))
        r = scan(url + '\n')
        self.assertHidden(r, secret)

    def test_an_azure_sas_signature_is_masked(self):
        sig = rand(43, ALNUM + '%', 'sig') + '%3D'
        r = scan('https://acct.blob.core.windows.net/c/backup.bak?sv=2022-11-02&sr=b&sp=r'
                 f'&se=2030-01-01T00%3A00%3A00Z&sig={sig}\n')
        self.assertHidden(r, sig[:20])
        self.assertIn('azure_sas', kinds(r))
        (url,) = r['indicators']['url']
        self.assertIn('sv=2022-11-02', url)

    def test_a_url_ends_at_a_comma(self):
        r = scan('example,https://example.com/login,alice,Hunter22!\n')
        self.assertEqual(list(r['indicators']['url']), ['https://example.com/login'])
        self.assertHidden(r, 'Hunter22')

    def test_tokens_in_the_path_or_fragment_are_masked(self):
        share = rand(32, seed='share')
        after_key = rand(12, seed='key')
        fragment = rand(40, seed='frag')
        r = scan(f'https://files.example.net/share/{share}/report.pdf\n'
                 f'https://api.example.net/key/{after_key}/status\n'
                 f'https://app.example.com/callback#access_token={fragment}&state=x1\n')
        self.assertHidden(r, share, after_key, fragment)
        self.assertEqual(len(r['indicators']['url']), 3)

    def test_session_ids_in_path_parameters_are_masked(self):
        # ;jsessionid= rides on a path segment, ahead of the query: it came out whole
        java = rand(32, HEX.upper(), 'js')
        php = rand(26, HEX, 'php')
        urls = [f'http://app.example.com/shop/cart.do;jsessionid={java}?item=5',
                f'http://app.example.com/index.php;PHPSESSID={php}',
                f'http://app.example.com/a;jsessionid={java}/b/report.jsp']
        for url in urls:
            with self.subTest(url=url[:40]):
                masked = file_scan.mask_url(url)
                self.assertNotIn(java[4:], masked)
                self.assertNotIn(php[4:], masked)
        self.assertTrue(file_scan.mask_url(urls[0]).startswith(
            'http://app.example.com/shop/cart.do;jsessionid='))
        self.assertTrue(file_scan.mask_url(urls[0]).endswith('?item=5'))
        self.assertTrue(file_scan.mask_url(urls[2]).endswith('/b/report.jsp'))
        r = scan('\n'.join(urls) + '\n')
        self.assertHidden(r, java[4:], php[4:])
        self.assertEqual(len(r['indicators']['url']), 3)
        from src.forensics import http_request_details
        seen = http_request_details(f'GET /shop/cart.do;jsessionid={java}?item=5 HTTP/1.1\r\n'
                                    'Host: app.example.com\r\n\r\n'.encode())
        self.assertNotIn(java[4:], seen['request'])

    def test_plain_path_parameters_are_left_alone(self):
        for url in ('ftp://ftp.example.com/pub/readme.txt;type=a',
                    'https://maps.example.com/tiles;z=12;x=2048;y=1361/tile.png',
                    'https://example.com/a;b/c'):
            self.assertEqual(file_scan.mask_url(url), url)

    def test_a_password_holding_url_punctuation_is_masked_whole(self):
        # pasted into a URL unescaped, a password can hold '@', '/', '?' or '#',
        # and was masked only as far as the first of them
        a, b, c = rand(6, seed='pa'), rand(9, seed='pb'), rand(7, seed='pc')
        for password in (f'{a}@{b}/{c}', f'{a}@{b}', f'{a}/{b}', f'{a}/{b}@{c}', f'{a}?{b}#{c}',
                         f'{a}#{b}@{c}', f'{a}@{b}/{c}@{c}'):
            for scheme in ('https', 'postgres'):
                with self.subTest(password=password, scheme=scheme):
                    url = f'{scheme}://admin:{password}@git.example.com/x.git'
                    self.assertEqual(file_scan.mask_url(url), f'{scheme}://admin:****@git.example.com/x.git')
                    r = scan(f'git clone {url}\n')
                    dumped = json.dumps(r).lower()
                    for piece in (a, b, c):
                        self.assertNotIn(piece.lower(), dumped)
                    self.assertEqual(r['indicators']['email'], {})
                    if scheme == 'https':
                        self.assertEqual(list(r['indicators']['url']),
                                         ['https://admin:****@git.example.com/x.git'])
                        self.assertEqual(list(r['indicators']['domain']), [])

    def test_a_password_with_no_user_name_or_an_email_for_one(self):
        # neither was seen as a password, and each came out as an email address
        a, b = rand(13, seed='ra'), rand(12, seed='rb')
        r = scan(f'REDIS_URL=redis://:{a}@cache.example.com:6379/0\n'
                 f'relay smtp://ops@example.com:{b}@smtp.example.com:587 tls\n')
        dumped = json.dumps(r).lower()
        self.assertNotIn(a[2:].lower(), dumped)
        self.assertNotIn(b.lower(), dumped)
        self.assertIn('url_password', kinds(r))
        self.assertNotIn('smtp.example.com', ' '.join(r['indicators']['email']))

    def test_an_at_sign_after_the_host_of_a_url_with_a_password(self):
        # the host is plainly a host, so it is kept, and what lies between it
        # and the later '@' is hidden in case it is more of the password
        a, b = rand(8, seed='qa'), rand(9, seed='qb')
        r = scan(f'https://deploy:{a}@npm.example.com/@scope/pkg/-/pkg-1.0.0.tgz\n'
                 f'https://deploy:{a}@api.example.com/{b}/login?email=bob@example.org\n')
        self.assertHidden(r, a[2:], b)
        self.assertEqual(sorted(r['indicators']['url']),
                         ['https://deploy:****@api.example.com/****@example.org',
                          'https://deploy:****@npm.example.com/@scope/pkg/-/pkg-1.0.0.tgz'])
        self.assertEqual(kinds(r), ['url_password', 'url_password'])

    def test_an_at_sign_in_a_path_is_not_a_password(self):
        for url in ('https://registry.example.com/@scope/pkg/-/pkg-1.0.0.tgz',
                    'https://example.com:8443/users/bob@example.org',
                    'https://[2001:db8::1]:8443/users/bob@example.org',
                    'https://bob@example.com/users/bob@example.org',
                    'http://example.com:/users/bob@example.org'):
            with self.subTest(url=url):
                self.assertEqual(file_scan.mask_url(url), url)
                self.assertEqual(kinds(scan(url + '\n')), [])

    def test_ordinary_urls_are_left_alone(self):
        url = 'https://docs.example.com/guide/install?lang=en&page=2#setup'
        r = scan(f'see {url} and https://bob:Pa55word@site.example.com/a\n')
        self.assertIn(url, r['indicators']['url'])
        self.assertIn('https://bob:****@site.example.com/a', r['indicators']['url'])


class TestPasswordExports(unittest.TestCase):
    """H2: a browser password export put every saved password in clear."""

    def check(self, text, passwords, name='passwords.csv'):
        r = scan(text, name)
        dumped = json.dumps(r)
        for p in passwords:
            self.assertNotIn(p, dumped)
        found = [s for s in r['secrets'] if s['kind'] == 'export_password']
        self.assertEqual(len(found), len(passwords))
        self.assertTrue(all(s['severity'] == 'CRITICAL' for s in found))
        return r, found

    def test_a_chrome_or_edge_export(self):
        pw = ['Hunter22!x', 'S3cret-' + rand(8, seed=1)]
        r, found = self.check('name,url,username,password,note\n'
                              f'example,https://example.com/login,alice@example.com,{pw[0]},\n'
                              f'shop,https://shop.example.org/,bob,{pw[1]},gift card\n', pw)
        self.assertEqual([s['line'] for s in found], [2, 3])
        self.assertEqual(sorted(r['indicators']['url']),
                         ['https://example.com/login', 'https://shop.example.org/'])
        self.assertIn('alice@example.com', r['indicators']['email'])

    def test_a_firefox_export_with_quotes_and_commas(self):
        pw = ['pa,ss"word' + rand(4, seed=2), 'plain' + rand(8, seed=3)]
        quoted = pw[0].replace('"', '""')
        self.check('"url","username","password","httpRealm","formActionOrigin","guid",'
                   '"timeCreated","timeLastUsed","timePasswordChanged"\n'
                   f'"https://a.example.com","carol","{quoted}",,"https://a.example.com",'
                   '"{x}","1","2","3"\n'
                   f'"https://b.example.com","dave","{pw[1]}",,"","{{y}}","1","2","3"\n', pw)

    def test_a_bitwarden_export(self):
        pw = ['Bw-' + rand(12, seed=4)]
        self.check('folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,'
                   'login_password,login_totp\n'
                   f',,login,Mail,,,0,https://mail.example.com,erin,{pw[0]},\n', pw)

    def test_a_password_shaped_like_an_address_is_not_an_indicator(self):
        r, _ = self.check('name,url,username,password\n'
                          'x,https://x.example.com/,frank,ops@evil-example.net\n',
                          ['ops@evil-example.net'])
        self.assertNotIn('evil-example.net', r['indicators']['domain'])
        self.assertEqual(list(r['indicators']['email']), [])


class TestSecretShapes(unittest.TestCase):

    def test_new_token_kinds(self):
        account_key = base64.b64encode(rand(64, seed='az').encode()).decode()
        npmrc = guid('npm')
        cases = {
            'azure_storage_key': ('DefaultEndpointsProtocol=https;AccountName=acct;AccountKey='
                                  f'{account_key};EndpointSuffix=core.windows.net', account_key[:40]),
            'twilio_api_key': ('SK' + rand(32, HEX, 'tw'), rand(32, HEX, 'tw')),
            'twilio_auth_token': ('TWILIO_AUTH_TOKEN=' + rand(32, HEX, 'ta'), rand(32, HEX, 'ta')),
            'sendgrid_key': ('SG.' + rand(22, URLSAFE, 'sg1') + '.' + rand(43, URLSAFE, 'sg2'),
                             rand(43, URLSAFE, 'sg2')),
            'mailgun_key': ('key-' + rand(32, seed='mg'), rand(32, seed='mg')),
            'npm_token': ('npm_' + rand(36, seed='npm'), rand(36, seed='npm')),
            'npm_auth': (f'//registry.npmjs.org/:_authToken={npmrc}', npmrc),
            'pypi_token': ('pypi-AgEIcHlwaS5vcmc' + rand(60, URLSAFE, 'py'), rand(60, URLSAFE, 'py')),
            'gitlab_token': ('glpat-' + rand(20, seed='gl'), rand(20, seed='gl')),
            'docker_auth': ('{"auths": {"registry.example.com": {"auth": "' +
                            base64.b64encode(b'ci:' + rand(16, seed='dk').encode()).decode() + '"}}}',
                            base64.b64encode(b'ci:' + rand(16, seed='dk').encode()).decode()),
        }
        for kind, (text, raw) in cases.items():
            with self.subTest(kind=kind):
                r = scan(text + '\n')
                self.assertIn(kind, kinds(r))
                self.assertNotIn(raw, json.dumps(r))

    def test_a_gcp_service_account_is_one_labelled_finding(self):
        body = '\\n'.join(rand(64, ALNUM + '+/', f'pem{i}') for i in range(4))
        sa = json.dumps({'type': 'service_account', 'project_id': 'demo',
                         'private_key_id': rand(40, HEX, 'kid'),
                         'private_key': '-----BEGIN PRIVATE KEY-----\n' + body +
                                        '\n-----END PRIVATE KEY-----\n',
                         'client_email': 'svc@demo.iam.gserviceaccount.com'})
        r = scan(sa, 'demo-sa.json')
        self.assertEqual(kinds(r), ['gcp_service_account'])
        self.assertEqual(r['secrets'][0]['value'], '(service-account private key)')

    def test_settings_named_with_a_prefix(self):
        """DB_PASSWORD= and friends: '_' is a word character, so \\bpassword missed them."""
        values = ['Pg-' + rand(10, seed=i) for i in range(4)]
        text = (f'DB_PASSWORD={values[0]}\nSECRET_KEY={values[1]}\n'
                f'GITHUB_TOKEN={values[2]}\nJWT_SECRET="{values[3]}"\n')
        r = scan(text, 'config.txt')
        self.assertEqual(kinds(r), ['password'] * 4)
        self.assertEqual([s['line'] for s in r['secrets']], [1, 2, 3, 4])
        dumped = json.dumps(r)
        for v in values:
            self.assertNotIn(v, dumped)

    def test_env_files_are_read_by_name(self):
        text = (f'ENCRYPTION_KEY={rand(24, seed="ek")}\nSESSION_SALT={rand(16, seed="ss")}\n'
                f'NEXT_PUBLIC_SITE_KEY={rand(20, seed="pk")}\nAPP_PORT=8080\n'
                'MAIL_PASSWORD=${MAIL_PASSWORD}\n')
        self.assertEqual(kinds(scan(text, 'deploy/.env.production')), ['env_secret'] * 2)
        # elsewhere the names alone are not enough (the random key still
        # reads as a high-entropy string)
        self.assertNotIn('env_secret', kinds(scan(text, 'deploy/settings.txt')))

    def test_camel_case_settings(self):
        r = scan('{"dbPassword": "' + rand(14, seed='db') + '", "nextPageToken": "' +
                 rand(30, seed='np') + '"}\nAdminPassword="' + rand(12, seed='ad') + '"\n')
        self.assertEqual(kinds(r), ['password', 'password'])

    def test_code_is_still_not_a_password(self):
        r = scan('self.api_key = api_key\ntoken = handle.read().strip()\n'
                 'run(secret=True)\nInvalidToken = Exception\n'
                 "headers = {'X-Netmon-Token': TOKEN}\npassword_hint = 'your pet'\n"
                 "if kind == 'private_key':\n    return mask(value)\n")
        self.assertEqual(r['secrets'], [])

    def test_passwords_in_scripts(self):
        a, b = 'Synth-' + rand(8, seed='a'), 'Synth-' + rand(8, seed='b')
        r = scan(f"$pw = ConvertTo-SecureString '{a}' -AsPlainText -Force\n"
                 f'net user svc_backup {b} /add\n', 'setup.ps1')
        self.assertEqual(kinds(r), ['password', 'password'])
        self.assertNotIn(a, json.dumps(r))
        self.assertNotIn(b, json.dumps(r))


class TestMoreSecretFormats(unittest.TestCase):
    """Passwords written without ':' or '=' before them: PHP, credential
    files, command lines, SQL, network device configs, and password hashes."""

    def found(self, text, kind='password', name='notes.txt', secret=None):
        r = scan(text, name)
        self.assertIn(kind, kinds(r), text)
        if secret is not None:
            self.assertNotIn(secret, json.dumps(r))      # masked wherever it goes
        return r

    def quiet(self, text, name='notes.txt'):
        r = scan(text, name)
        self.assertEqual([s for s in r['secrets'] if s['kind'] in ('password', 'password_hash')],
                         [], text)

    def test_php(self):
        pw = rand(14, seed='php')
        self.found(f"define('DB_PASSWORD', '{pw}');\n", secret=pw)
        self.found(f'define( "SMTP_PASS", "{pw}" );\n', secret=pw)
        self.found(f"$config = ['host' => 'db', 'password' => '{pw}'];\n", secret=pw)
        self.found(f"  :password => \"{pw}\",\n", secret=pw)
        for text in ("define('DB_PASSWORD', '');\n", "define('DB_PASSWORD', getenv('DB_PASS'));\n",
                     "define('AUTH_KEY', 'put your unique phrase here');\n",
                     "'password' => 'required|string|min:8|confirmed',\n",
                     "'password' => 'The provided password is incorrect.',\n",
                     "'password' => $request->password,\n", "'password' => '{{ password }}',\n",
                     "'password' => '<password>',\n"):
            with self.subTest(text=text):
                self.quiet(text)

    def test_netrc_and_pgpass(self):
        pw = rand(12, seed='netrc')
        self.found(f'machine ftp.example.com login deploy password {pw}\n', secret=pw)
        self.found(f'machine git.example.com\n  login deploy\n  password {pw}\n', name='.netrc', secret=pw)
        self.found(f'db.example.com:5432:app:appuser:{pw}\n', name='.pgpass', secret=pw)
        self.found(f'*:*:*:report:{pw}\n', name='pgpass.conf', secret=pw)
        self.quiet('machine ftp.example.com login deploy password <password>\n')
        self.quiet('machine git.example.com\n  login deploy\n  password $TOKEN\n', name='.netrc')
        self.quiet('# hostname:port:database:username:password\n', name='.pgpass')
        # outside a .pgpass, a line of colons is something else (/etc/passwd, a log)
        self.quiet(f'db.example.com:5432:app:appuser:{pw}\n')

    def test_command_lines(self):
        pw = rand(12, seed='cli')
        self.found(f'mysqldump --user backup --password {pw} shop > shop.sql\n', secret=pw)
        self.found(f"sshpass -p '{pw}' ssh admin@192.0.2.10\n", secret=pw)
        self.found(f'sshpass -p{pw} scp a.txt admin@192.0.2.10:\n', secret=pw)
        self.found(f'curl -u admin:{pw} https://nas.example.com/api/status\n', secret=pw)
        self.found(f'curl -s --user "admin:{pw}" -X POST https://nas.example.com/api\n', secret=pw)
        for text in ('mysqldump --password $DB_PASS shop\n', 'tool --password <password>\n',
                     'tool --password-file /etc/tool/pw\n', 'tool --password --verbose\n',
                     'use the --username and --password options instead\n',
                     'sshpass -p "$SSHPASS" ssh admin@192.0.2.10\n',
                     'docker run -u 1000:1000 -v /data:/data example/app\n',
                     'curl -u "$USER:$PASS" https://nas.example.com/\n'):
            with self.subTest(text=text):
                self.quiet(text)

    def test_sql(self):
        pw = rand(12, seed='sql')
        self.found(f"CREATE USER 'app'@'%' IDENTIFIED BY '{pw}';\n", secret=pw)
        self.found(f"ALTER USER app IDENTIFIED WITH caching_sha2_password BY '{pw}';\n", secret=pw)
        self.found("GRANT ALL ON *.* TO 'old'@'localhost' IDENTIFIED BY PASSWORD "
                   f"'*{rand(40, HEX, 'my').upper()}';\n", kind='password_hash')
        self.quiet("ALTER USER app IDENTIFIED BY '';\n")
        self.quiet("Load the dynamic library identified by 'name'.\n")
        self.quiet("CREATE USER app IDENTIFIED BY '<password>';\n")

    def test_network_device_configs(self):
        pw = rand(12, seed='ios')
        md5 = '$1$' + rand(4, seed='s') + '$' + rand(22, ALNUM + './', 'h')
        self.found(f'enable secret 0 {pw}\n', secret=pw)
        self.found(f'enable secret 5 {md5}\n', kind='password_hash', secret=md5[8:])
        self.found(f'username admin privilege 15 secret {pw}\n', secret=pw)
        self.found(f'username backup password 7 {rand(16, "0123456789ABCDEF", "t7")}\n')
        self.found(f'line vty 0 4\n password 7 {rand(16, "0123456789ABCDEF", "v7")}\n')
        self.found(f'snmp-server community {pw} RO\n', secret=pw)
        self.found(f'crypto isakmp key {pw} address 192.0.2.1\n', secret=pw)
        self.found(f'tunnel-group 192.0.2.1 ipsec-attributes\n ikev1 pre-shared-key {pw}\n', secret=pw)
        self.found(f' pre-shared-key address 192.0.2.1 key {pw}\n', secret=pw)
        for text in ('snmp-server community public RO\n', 'enable secret <password>\n',
                     'snmp-server community ******** RW\n'):
            with self.subTest(text=text):
                self.quiet(text)

    def test_password_hashes_are_a_lower_severity(self):
        apr = '$apr1$' + rand(8, ALNUM, 'a') + '$' + rand(22, ALNUM + './', 'b')
        sha512 = '$6$' + rand(16, ALNUM, 'c') + '$' + rand(86, ALNUM + './', 'd')
        r = self.found(f'admin:{apr}\n', kind='password_hash', name='.htpasswd', secret=apr[10:])
        self.assertEqual(r['secrets'][0]['severity'], 'MEDIUM')
        self.found(f'root:{sha512}:19700:0:99999:7:::\n', kind='password_hash', name='shadow',
                   secret=sha512[10:])
        self.quiet('root:*:19700:0:99999:7:::\ndaemon:!:19700::::::\n', name='shadow')
        self.quiet('root:x:0:0:root:/root:/bin/bash\n', name='passwd')


class TestWindowsLeaks(unittest.TestCase):

    def test_unattend_passwords_are_decoded_then_masked(self):
        user = 'Synth3tic-' + rand(6, seed='u')
        admin = 'Adm1n-' + rand(6, seed='a')
        enc = {k: base64.b64encode((v + suffix).encode('utf-16-le')).decode()
               for k, v, suffix in (('user', user, 'Password'), ('admin', admin, 'AdministratorPassword'))}
        xml = ('<unattend xmlns="urn:schemas-microsoft-com:unattend"><settings><component>'
               '<UserAccounts><AdministratorPassword><Value>' + enc['admin'] + '</Value>'
               '<PlainText>false</PlainText></AdministratorPassword>\n<LocalAccounts><LocalAccount>'
               '<Password><Value>' + enc['user'] + '</Value><PlainText>false</PlainText></Password>'
               '</LocalAccount></LocalAccounts></UserAccounts>\n<AutoLogon><Password><Value>'
               '*SENSITIVE*DATA*DELETED*</Value></Password></AutoLogon></component></settings></unattend>')
        r = scan(xml, 'Panther/unattend.xml')
        self.assertEqual(kinds(r), ['unattend_password', 'unattend_password'])
        # the mask shows the start of the password, not of its base64
        self.assertEqual(sorted(s['value'][:2] for s in r['secrets']), sorted([admin[:2], user[:2]]))
        dumped = json.dumps(r)
        for raw in (user, admin, enc['user'], enc['admin']):
            self.assertNotIn(raw, dumped)

    def test_group_policy_cpassword_is_decrypted_and_masked(self):
        try:
            from cryptography.hazmat.primitives import padding
            from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        except ImportError:
            self.skipTest('needs cryptography')
        clear = 'Gpp-' + rand(10, seed='gpp')
        padder = padding.PKCS7(128).padder()
        data = padder.update(clear.encode('utf-16-le')) + padder.finalize()
        enc = Cipher(algorithms.AES(file_scan._GPP_KEY), modes.CBC(b'\x00' * 16)).encryptor()
        cpassword = base64.b64encode(enc.update(data) + enc.finalize()).decode().rstrip('=')
        xml = ('<Groups clsid="{3125E937-EB16-4b4c-9934-544FC6D24D26}"><User name="Administrator">'
               f'<Properties action="U" newName="" cpassword="{cpassword}" userName="Administrator"/>'
               '</User></Groups>')
        r = scan(xml, 'Machine/Preferences/Groups/Groups.xml')
        self.assertEqual(kinds(r), ['gpp_cpassword'])
        self.assertEqual(r['secrets'][0]['value'][:2], clear[:2])
        dumped = json.dumps(r)
        self.assertNotIn(clear, dumped)
        self.assertNotIn(cpassword[:16], dumped)

    def test_wifi_profiles(self):
        key = 'Wifi-' + rand(10, seed='w')
        profile = ('<WLANProfile><name>Office</name><MSM><security><sharedKey>'
                   '<keyType>passPhrase</keyType><protected>{p}</protected>'
                   '<keyMaterial>{k}</keyMaterial></sharedKey></security></MSM></WLANProfile>')
        clear = scan(profile.format(p='false', k=key), 'Wi-Fi-Office.xml')
        self.assertEqual([(s['kind'], s['severity']) for s in clear['secrets']], [('wifi_key', 'HIGH')])
        self.assertNotIn(key, json.dumps(clear))
        sealed = scan(profile.format(p='true', k='01000000D08C9DDF' + rand(64, HEX, 'd')), 'w.xml')
        self.assertEqual([(s['kind'], s['severity']) for s in sealed['secrets']],
                         [('wifi_key_protected', 'LOW')])

    def test_keepass_databases_are_flagged(self):
        magic = b'\x03\xd9\xa2\x9a\x67\xfb\x4b\xb5' + os.urandom(64)
        for name, data in (('vault.bin', magic), ('Passwords.kdbx', b'\x00' * 32)):
            with self.subTest(name=name):
                r = file_scan.scan_bytes(name, data)
                self.assertEqual(kinds(r), ['keepass_db'])
                self.assertEqual(r['secrets'][0]['value'], '(KeePass database file)')

    def test_putty_private_keys(self):
        key = ('PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: none\nComment: demo\n'
               'Public-Lines: 2\n' + rand(64, ALNUM + '+/', 'pub') + '\n' + rand(20, seed='pub2') +
               '\nPrivate-Lines: 1\n' + rand(44, ALNUM + '+/', 'priv') + '\nPrivate-MAC: ' +
               rand(64, HEX, 'mac') + '\n')
        r = scan(key, 'id_ed25519.ppk')
        self.assertEqual(kinds(r), ['private_key'])


class TestHighEntropy(unittest.TestCase):

    def test_a_random_value_is_flagged(self):
        value = rand(40, seed='blob')
        r = scan(f'session_blob = "{value}"\n', 'settings.ini')
        self.assertEqual(kinds(r), ['high_entropy'])
        self.assertEqual(r['secrets'][0]['severity'], 'MEDIUM')
        self.assertNotIn(value, json.dumps(r))

    def test_quiet_on_the_usual_noise(self):
        b64 = base64.b64encode(os.urandom(64)).decode()
        png = base64.b64encode(b'\x89PNG' + os.urandom(400)).decode()
        minified = 'var ' + ','.join(f'k{i}="{rand(30, seed=i)}"' for i in range(80)) + ';\n'
        cases = [
            ('package-lock.json', f'"integrity": "sha512-{b64}",\n"version": "4.17.21"\n'),
            ('app.log', f'request_id = {guid("r")}\ncommit = {rand(40, HEX, "c")}\n'
                        f'checksum: {rand(64, HEX, "s")}\n'),
            ('page.html', f'icon = "data:image/png;base64,{png}"\n'),
            ('style.css', f'src: url(data:font/woff2;base64,{png}) format("woff2");\n'),
            ('bundle.js', minified),
            ('names.py', 'handler = getElementsByTagNameNS2\nlabel = SomeLongCamelCaseIdentifier1\n'
                         'chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"\n'),
        ]
        for name, text in cases:
            with self.subTest(name=name):
                self.assertNotIn('high_entropy', kinds(scan(text, name)))
        binary = bytes(range(256)) * 8 + f'key={rand(30, seed="bin")}\n'.encode()
        self.assertNotIn('high_entropy', kinds(file_scan.scan_bytes('blob.dat', binary)))


class TestInternalNames(unittest.TestCase):

    def test_domains_carry_a_scope(self):
        r = scan('fs01.corp.local printer.lan build.internal nas.home.arpa svc.example.com '
                 'login.acme-intranet.net\n', internal_domains=('acme-intranet.net',))
        scopes = {d: info['scope'] for d, info in r['indicators']['domain'].items()}
        self.assertEqual(scopes, {'fs01.corp.local': 'internal', 'printer.lan': 'internal',
                                  'build.internal': 'internal', 'nas.home.arpa': 'internal',
                                  'svc.example.com': 'public', 'login.acme-intranet.net': 'internal'})

    def test_domain_scope(self):
        self.assertEqual(file_scan.domain_scope('wpad'), 'internal')
        self.assertEqual(file_scan.domain_scope('host.test'), 'reserved')
        self.assertEqual(file_scan.domain_scope('4.3.2.1.in-addr.arpa'), 'reserved')
        self.assertEqual(file_scan.domain_scope('Example.COM.'), 'public')

    def test_unc_paths_and_their_hosts(self):
        text = (f'copy {B * 2}fs01{B}finance${B}q3.xlsx and {B * 2}nas.corp.local{B}backups\n'
                f'"path": "{B * 4}printsrv{B * 2}queue1"\n'
                f'not paths: C:{B * 2}Users{B * 2}bob {B * 2}?{B}C:{B}x "{B * 2}nfoo{B * 2}tbar"\n')
        r = scan(text)
        self.assertEqual(sorted(r['indicators']['unc']),
                         sorted([f'{B * 2}fs01{B}finance$', f'{B * 2}nas.corp.local{B}backups',
                                 f'{B * 2}printsrv{B}queue1']))
        self.assertEqual(sorted(r['indicators']['host']), ['fs01', 'printsrv'])
        self.assertEqual(r['indicators']['host']['fs01']['scope'], 'internal')

    def test_single_label_hosts_in_settings_and_urls(self):
        r = scan('Server=SQLPROD01;Database=x;\nData Source=fileserver01;\nsmtp_host: mailrelay\n'
                 'see http://intranet/wiki and http://localhost:8080/\nServer: nginx\n'
                 'self.server = WebServer(port)\n')
        self.assertEqual(sorted(r['indicators']['host']),
                         ['fileserver01', 'intranet', 'mailrelay', 'sqlprod01'])

    def test_code_objects_are_not_domains(self):
        r = scan('if (window.top !== window.self) { parent.top.location = x; }\n', 'frame.js')
        self.assertEqual(r['indicators']['domain'], {})


class TestVolume(unittest.TestCase):

    def test_secrets_per_kind_are_capped_but_counted(self):
        text = ''.join(f'password = Synth{i:03d}x!\n' for i in range(120))
        r = scan(text, 'dump.txt')
        self.assertEqual(len(r['secrets']), file_scan.MAX_SECRETS_PER_KIND)
        self.assertEqual(r['secret_counts'], {'password': 120})

    def test_one_secret_is_reported_once(self):
        token = 'ghp_' + rand(36, seed='once')
        r = scan(f'GITHUB_TOKEN={token}\n', '.env')
        self.assertEqual(kinds(r), ['github_token'])


# The patterns _strip_tags, _key_blocks and _xml_password_elements replaced,
# with their bounds as parameters so that short samples reach them.
def old_tags(limit):
    return re.compile(r'<[^>]{0,%d}>' % limit)


def old_pem(limit):
    return re.compile(r'-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----'
                      r'(?:[\s\S]{0,%d}?-----END [A-Z ]{0,40}-----)?' % limit)


def old_putty(limit):
    return re.compile(r'PuTTY-User-Key-File-\d+:[^\r\n]{0,200}'
                      r'(?:[\s\S]{0,%d}?Private-MAC:[^\r\n]*)?' % limit)


def old_xml_password(attrs, inner):
    return re.compile(r'(?is)<((?:[\w-]+:)?(?:AdministratorPassword|AdminPassword|Password|'
                      r'Passwd|Pass|Pwd))(\s[^>]{0,%d})?>(.{0,%d}?)</\1\s*>' % (attrs, inner))


class TestBoundedSpans(unittest.TestCase):
    """The spans the old regexes matched, found in one reading of the text."""

    def samples(self, pieces, seed, count=4000, longest=24):
        rng = random.Random(seed)
        for _ in range(count):
            yield ''.join(rng.choice(pieces) for _ in range(rng.randrange(1, longest)))

    def test_tags_are_dropped_as_the_regex_dropped_them(self):
        for limit in (0, 3, 2000):
            old = old_tags(limit)
            with mock.patch.object(file_scan, '_TAG_MAX', limit):
                for text in self.samples(['<', '>', 'a', 'bc', ' ', '<w:t>', '</w:t>'], limit):
                    self.assertEqual(file_scan._strip_tags(text), old.sub(' ', text), text)
        for text in ('<' + 'a' * 2000 + '>x', '<' + 'a' * 2001 + '>x', '<<' + 'a' * 2000 + '>x',
                     '<a>' * 3 + '<' * 5000 + '>' + '<b>', ''):
            self.assertEqual(file_scan._strip_tags(text), old_tags(2000).sub(' ', text))

    def test_key_blocks_are_the_ones_the_regex_matched(self):
        pem = ['-----BEGIN PRIVATE KEY-----', '-----BEGIN RSA PRIVATE KEY-----', '-----END PRIVATE KEY-----',
               '-----END ', '-----', 'MIIE', '\n', ' ', 'PRIVATE KEY BLOCK-----', '-----BEGIN PGP ']
        putty = ['PuTTY-User-Key-File-2:', 'PuTTY-User-Key-File-3: ssh-ed25519', 'Private-MAC:', 'Private-MAC: 0f',
                 'AAAA', '\n', '\r\n', ' ', 'x' * 150]
        for limit in (0, 20, 12000):
            for begin, end, old, pieces in (
                    (file_scan._PEM_BEGIN, file_scan._PEM_END, old_pem(limit), pem),
                    (file_scan._PUTTY_BEGIN, file_scan._PUTTY_END, old_putty(limit), putty)):
                with mock.patch.object(file_scan, '_KEY_BLOCK_MAX', limit):
                    for text in self.samples(pieces, limit):
                        self.assertEqual(
                            list(file_scan._key_blocks(text, begin.finditer(text), end)),
                            [m.span() for m in old.finditer(text)], text)

    def test_password_elements_are_the_ones_the_regex_matched(self):
        pieces = ['<Pwd>', '</Pwd>', '<Password>', '</password >', '<ns:Pass a="1">', '</ns:Pass>',
                  '<Pass', '</Pass', '>', '<', ' ', '\n', 'x', 'hunter', '<Value>', '</Value>',
                  '<AdministratorPassword\tb="2" >', '</AdministratorPassword>', '<Passwd x', 'ns:']
        for attrs, inner in ((500, 4000), (4, 9), (0, 0)):
            old = old_xml_password(attrs, inner)
            with mock.patch.object(file_scan, '_XML_ATTRS_MAX', attrs), \
                    mock.patch.object(file_scan, '_XML_INNER_MAX', inner):
                for text in self.samples(pieces, attrs):
                    self.assertEqual(
                        list(file_scan._xml_password_elements(text, file_scan._XML_OPEN.finditer(text))),
                        [(m.group(1), m.group(2) or '', m.start(3), m.end(3)) for m in old.finditer(text)],
                        text)


class TestHostileText(unittest.TestCase):
    """
    Text built to make a pattern slow: one opening repeated, with nothing to
    close it. A regex search holds the GIL, so a slow one stops capture, the
    GUI and the dashboard for as long as it runs. Every pattern with a bounded
    wildcard in it has its opening here; a new one should add its own.

    Times are measured against ordinary text of the same size on the same
    machine, so a slow CI runner does not flake them. The slowest of these
    takes about 5 times as long as ordinary text; the patterns this was
    written for (tags, password elements, private-key blocks) took 30 times.
    """

    SIZE = 128 * 1024
    TIMES_ORDINARY = 12
    OPENINGS = [
        '<', '<a ', '<Pwd>', '<Pwd><', '<x:Pwd>', '<Password a="', '</Pwd>', '<Pwd></Pwd', '<Pwd><Value>',
        '-----BEGIN PRIVATE KEY-----', '-----BEGIN RSA PRIVATE KEY-----\n', '-----END ', '-----',
        '-----BEGIN PRIVATE KEY----------END', 'PuTTY-User-Key-File-2:', 'PuTTY-User-Key-File-2:\n',
        'Private-MAC:', '"private_key":"-----BEGIN', '<keyMaterial>', '<keyMaterial>x', 'cpassword="',
        '"auth":"', '_authToken=', 'password=', 'password = "', 'x_password_', 'aPassword', 'aTokenKey = ',
        'convertto-securestring "', 'net user a ', 'http://a:', 'https://a/a;', 'https://a?a=', 'a://a:a', 'a://:a@',
        'authorization: basic ', 'authorization: bearer ', 'twilio_', 'https://discord.com/api/webhooks/',
        'eyJaaaaaaaa.', 'a.', 'a-', 'a_', 'a=', 'aa=', 'AA=', 'a@', 'a@a.', '1.', 'ff:', '00-', '4111 ',
        '123-45-', B * 2 + 'a' + B, B * 4 + 'a', 'host=', 'data source', 'stream\n', 'pass,', 'pass\n',
        'export SECRET=', 'SECRET="', ' ', '\n', '\t', 'A', '=', '"', "'", '\x00', 'a\x00',
        'powershell -', 'pwsh ', 'certutil ', 'regsvr32 ', 'rundll32 ', 'bitsadmin ', 'set-mppreference ',
        'i' 'ex ', '| i' 'ex', 'invoke-' 'expression', '.download' 'string(', 'mshta ', '-enc AAAA', '-e ',
        '<EventID', '<Data Name="a">',
        "define('a_pass', ", "'password' => '", 'machine a ', 'machine a login a ', '--password ',
        'sshpass -p ', '-u a:', 'curl -u a:', 'identified by ', 'identified with a by ',
        'enable secret ', 'username a ', 'username a privilege 1 ', 'snmp-server community ',
        'pre-shared-key ', 'pre-shared-key address a ', 'crypto isakmp key ', 'a:$6$', 'a:a:',
    ]

    @staticmethod
    def seconds(name, data):
        started = time.perf_counter()
        file_scan.scan_bytes(name, data)
        return time.perf_counter() - started

    def repeated(self, token):
        return (token * (self.SIZE // len(token) + 1))[:self.SIZE].encode('latin-1')

    def test_no_opening_repeated_takes_long(self):
        ordinary = self.repeated('2026-11-05 09:14:07 INFO  job 4411 finished: 12 files copied to the archive\n')
        unit = min(self.seconds('notes.txt', ordinary) for _ in range(3))
        limit = max(unit * self.TIMES_ORDINARY, 0.25)
        for token in self.OPENINGS:
            data = self.repeated(token)
            for name in ('notes.txt', 'unattend.xml') if token.startswith('<') else ('notes.txt',):
                with self.subTest(token=token, name=name):
                    # the better of two tries, so that one pause on a busy machine is not a failure
                    took = self.seconds(name, data)
                    if took >= limit:
                        took = min(took, self.seconds(name, data))
                    self.assertLess(took, limit)

    def test_a_document_part_of_nothing_but_tag_openings(self):
        # a 4 KB .docx whose document.xml was 4 MB of '<' held the GIL for ten seconds
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, 'w', zipfile.ZIP_DEFLATED) as zf:
            zf.writestr('word/document.xml', '<' * (4 * 1024 * 1024))
        self.assertLess(self.seconds('minutes.docx', buf.getvalue()), 3.0)


if __name__ == '__main__':
    unittest.main()

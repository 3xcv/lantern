# Writing signature rules

Lantern reads rules in a subset of the [Suricata rule language](https://docs.suricata.io/en/latest/rules/intro.html),
so what you learn here carries over to Suricata and Snort. Rules live in `rules/*.rules`, one per line, and `#`
starts a comment. Point `--rules` at another file or folder to use your own.

## Anatomy

```
alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"SQL injection: UNION SELECT in URI"; http.uri; content:"union"; nocase; content:"select"; nocase; classtype:web-application-attack; sid:1000001; rev:1; metadata:mitre T1190, tactic Initial Access, severity high;)
└─┬─┘ └┬─┘ └─────┬─────┘ └┬┘ └┬┘ └───┬──┘ └┬┘ └──────────────────────────── options ─────────────────────────────┘
action proto   source    sport dir  destination dport
```

| Part | Supported values |
|---|---|
| action | `alert` (`drop` and `reject` parse but act as `alert`: Lantern reads captures, it doesn't sit inline) |
| protocol | `tcp`, `udp`, `icmp`, `ip` (any), and the application protocols `http`, `dns`, `tls` |
| addresses | `any`, `$HOME_NET`, `$EXTERNAL_NET`, `10.0.0.5`, `10.0.0.0/24`, `[10.0.0.5,10.0.0.6]`, `!10.0.0.0/8` |
| ports | `any`, `80`, `[80,443]`, `1024:` (1024 and up), `:1023`, `!22` |
| direction | `->` (one way) or `<>` (either way) |

`$HOME_NET` comes from `home_net` in the config (by default the private ranges). `$EXTERNAL_NET` is everything
else.

## Options

| Option | Meaning |
|---|---|
| `msg:"text";` | the alert title (required) |
| `sid:N;` | unique rule number (required). Use 1000000 and up for local rules, like Suricata |
| `rev:N;` | rule revision |
| `content:"text";` | the buffer must contain these bytes. `|0d 0a|` writes raw bytes in hex. `content:!"x";` means must **not** contain |
| `nocase;` | the previous `content` ignores case |
| `pcre:"/regex/flags";` | a Python-compatible regular expression. Flags `i` (ignore case), `s`, `m` |
| `classtype:name;` | category, shown in the report |
| `metadata:mitre T1190, tactic Initial Access, severity high;` | ATT&CK technique, tactic and severity (`critical`, `high`, `medium`, `low`) for the alert |

Every `content` and `pcre` must match for the rule to fire. Their order and positions are not checked: `offset`,
`depth`, `distance` and `within` are not supported.

## Sticky buffers

A buffer keyword sets where the following `content` / `pcre` options look, until another buffer keyword:

| Buffer | Contents |
|---|---|
| (none) | the raw packet payload |
| `http.uri` | the request path and query, URL-decoded (`%27` becomes `'`) |
| `http.user_agent` | the User-Agent header |
| `http.host` | the Host header |
| `http.header` | the whole request line and headers |
| `dns.query` | the queried name (queries only, not responses) |
| `tls.sni` | the server name from the TLS ClientHello |

## Examples

```
# Someone looks up a dynamic-DNS domain (often used by malware)
alert dns $HOME_NET any -> any any (msg:"DNS lookup of a dynamic DNS domain"; dns.query; pcre:"/\.(duckdns\.org|no-ip\.com|ddns\.net)$/"; sid:1000100; rev:1; metadata:mitre T1568, tactic Command and Control, severity medium;)

# Outbound TLS to a paste site
alert tls $HOME_NET any -> any 443 (msg:"TLS connection to pastebin"; tls.sni; content:"pastebin.com"; sid:1000101; rev:1; metadata:mitre T1567, tactic Exfiltration, severity low;)

# SMB from the internet
alert tcp $EXTERNAL_NET any -> $HOME_NET 445 (msg:"SMB from outside"; content:"|ff|SMB"; sid:1000102; rev:1; metadata:mitre T1021.002, tactic Lateral Movement, severity high;)
```

## Testing a rule

1. Add it to a `.rules` file and run `python -m lantern rules`. A syntax error stops with the file and line number.
2. Run it against a capture that contains the attack and one that doesn't, and check it fires only on the first.
3. Add the attack to `lantern/samples.py` and the test suite. `test_every_detection_fires_exactly_once` then
   protects the rule from regressions.

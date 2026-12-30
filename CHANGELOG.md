# Changelog

What each release changed for you, newest first. Each line is a commit's summary, linked to its full description and diff. Releases before 4.3.2 are described by their release commits.

## 5.4.3 - 2026-12-30

### Fixes

- Fail a host name a search domain cannot take as `error.Network`, not a crash ([`233e5eb`](https://github.com/vpndetection-io/sdk-zig/commit/233e5ebb8d2a1a65f17ce7dfd30dc08c304c70b4))
- Connect to an IPv6 address in an http base URL or download link ([`ecb3d32`](https://github.com/vpndetection-io/sdk-zig/commit/ecb3d32208f1682e76022c42bc72ae6c4697e003))
- Take an upper-case HTTPS:// in a base URL or a download link ([`d23e155`](https://github.com/vpndetection-io/sdk-zig/commit/d23e1558b8687a4f2465b5f07185ed7112bb396d))
- Refuse a download link whose port ends in two colons ([`6179be8`](https://github.com/vpndetection-io/sdk-zig/commit/6179be8e367d196c26fdcd2f4287f2f71a32570d))

## 5.4.2 - 2026-12-29

### Fixes

- Refuse a base URL with a bare @ past its host, which can send the key away ([`f4a3367`](https://github.com/vpndetection-io/sdk-zig/commit/f4a3367bd28278be9e2d0405486a1f708aeb75e1))
- Refuse a raw @ in a base URL's password where it would move the host ([`490d5a8`](https://github.com/vpndetection-io/sdk-zig/commit/490d5a8521d3094028f351263243bf7fa8140098))

## 5.4.1 - 2026-12-28

### Fixes

- Fail on a bracketed or NUL-holding host name instead of ending the process ([`db5e64d`](https://github.com/vpndetection-io/sdk-zig/commit/db5e64dff5b062bb3d61a3e4ae0f758f2dccf58b))

## 5.4.0 - 2026-12-28

### Features

- Read how a residential or mobile proxy matched: address or block ([`8398890`](https://github.com/vpndetection-io/sdk-zig/commit/83988902243e9730bd79ff88dd4ef3d69833855d))

### Fixes

- Keep over-long batch lines from failing the addresses sent with them ([`14ad533`](https://github.com/vpndetection-io/sdk-zig/commit/14ad533d6a11c024531d46054ffb012b16c31c82))
- Fail a download link that is no whole http or https URL as a server error ([`59d110e`](https://github.com/vpndetection-io/sdk-zig/commit/59d110e6568cd48951dde385bb29423ce95cd14b))
- Keep a batch entry's error from repeating text that is no address ([`be2072f`](https://github.com/vpndetection-io/sdk-zig/commit/be2072f755b34f1101e718ddc40869ccb94544ab))
- Open a download link with an empty port, and refuse a host no resolver takes ([`3d1210d`](https://github.com/vpndetection-io/sdk-zig/commit/3d1210d40cc8ad0af5f08c854cc7bc61704ccf3f))

## 5.3.1 - 2026-12-27

### Fixes

- Keep the API key and a base URL's login out of a printed client and browser links ([`f17c925`](https://github.com/vpndetection-io/sdk-zig/commit/f17c9254257ec42d647e29b85c180b387a5295d0))
- Fail a host name the resolver cannot take as `error.Network` instead of crashing ([`9f67243`](https://github.com/vpndetection-io/sdk-zig/commit/9f672436c94e09a59d16f93a00b0d967d759a326), [`23aa404`](https://github.com/vpndetection-io/sdk-zig/commit/23aa404e1224127fa13bab8784a6461d8312ee1c))

## 5.3.0 - 2026-12-25

### Fixes

- Refuse text that is no IP address in lookup, with nothing sent ([`45f9ced`](https://github.com/vpndetection-io/sdk-zig/commit/45f9ced483f463b23968ba44b23e2e9061243d82))
- Read an IPv4 part with a leading zero as no address, as the API does ([`f3b940d`](https://github.com/vpndetection-io/sdk-zig/commit/f3b940df7237931b2b74eaf9b692b06b1be80894))
- Treat an empty download Location as a server error, retried ([`8cc8e23`](https://github.com/vpndetection-io/sdk-zig/commit/8cc8e23fafdd2d59972439284c519ba4de158106))
- Refuse an answer that sends null where a member may only be left out ([`9442de7`](https://github.com/vpndetection-io/sdk-zig/commit/9442de75ae2af247ba68d1741606553782c877aa))

## 5.2.0 - 2026-12-24

### Features

- Download history: each row's sample flag, status, key, address and User-Agent ([`6cc3afa`](https://github.com/vpndetection-io/sdk-zig/commit/6cc3afad41cb9b0637050de0b379a25609aa8fe6))

### Fixes

- Refuse a malformed IPv6 address rather than rewrite it ([`c362824`](https://github.com/vpndetection-io/sdk-zig/commit/c362824332be5f4fd3ef72a7cba3a90ffaa12584))
- Refuse a batch on a client concurrency of 0 in release builds too ([`6fcb676`](https://github.com/vpndetection-io/sdk-zig/commit/6fcb676d0795367fb1ae38b8c4aac1013d6008c2))
- Spec 2026.12.23: reworded throughout ([`55e9a65`](https://github.com/vpndetection-io/sdk-zig/commit/55e9a65c8405c8727553bfb669d8a43815295b8b))

## 5.1.4 - 2026-12-23

### Fixes

- An address no request can carry as written is refused alone and sent whole ([`a30e54a`](https://github.com/vpndetection-io/sdk-zig/commit/a30e54a4f36783d0888e9eced98a8f726f520bda))
- A connection whose write failed is closed rather than reused ([`7404b8b`](https://github.com/vpndetection-io/sdk-zig/commit/7404b8bc7d9c8f4d0637fcbc6f690758395cb550))
- Spec 2026.12.22.2: a spent quota, in place of an allowance ([`0db2461`](https://github.com/vpndetection-io/sdk-zig/commit/0db2461d18c7cca1e7c76c4c639a4fc98d58db90))

## 5.1.3 - 2026-12-22

### Fixes

- Judge a zoned IPv6 address without its zone ([`584e849`](https://github.com/vpndetection-io/sdk-zig/commit/584e8496e327fb9dcb5fda03a042623eeb30915f))
- Keep the API's longest error messages whole ([`dd89b32`](https://github.com/vpndetection-io/sdk-zig/commit/dd89b32d8ca678cb45afd4b203847aff7843d244))
- Spec 2026.12.22: the ISP proxy confidence levels reworded ([`ee6737c`](https://github.com/vpndetection-io/sdk-zig/commit/ee6737c55995655bbb3e42c678ab405264a0983c))

## 5.1.2 - 2026-12-18

### Fixes

- Close a connection whose answer arrives in an encoding not offered ([`b646430`](https://github.com/vpndetection-io/sdk-zig/commit/b646430f2dc04e4b5ab787ef3dbf596a23b53a38))
- Refuse a string member sent as an array ([`76acfe4`](https://github.com/vpndetection-io/sdk-zig/commit/76acfe44e548ed5ba9b64386003a18dc8348e4d8))
- Capped answer: say the organization's quota is used up ([`ef92646`](https://github.com/vpndetection-io/sdk-zig/commit/ef92646e7a283a12d28db0aae0a45b61c88df987))
- Spec 2026.12.14.3: a paid plan answers its own fields ([`ab687bf`](https://github.com/vpndetection-io/sdk-zig/commit/ab687bf4d1280de74dff1f460ddecc3bbacf931c))
- Spec 2026.12.14: an ISP proxy's medium confidence names no confirmed seller ([`f2c9232`](https://github.com/vpndetection-io/sdk-zig/commit/f2c923292bace7500a971329bc36aefdce2dc905))

## 5.1.1 - 2026-12-11

### Fixes

- Cache: a ttl past 292 years is kept as that, never overflowing ([`943b2b5`](https://github.com/vpndetection-io/sdk-zig/commit/943b2b56f98033701d6e503a1929302c4ced7673))
- Cache: one entry for every spelling of an IPv6 address ([`f0c226a`](https://github.com/vpndetection-io/sdk-zig/commit/f0c226a622e9e139342fcbc0e5a231a82c752c71))
- Spec 2026.12.06: a public proxy flag turns false 90 days after the last sighting ([`805bc7d`](https://github.com/vpndetection-io/sdk-zig/commit/805bc7d83dbfba41a5b56e168427ac1170353de0))
- Spec 2026.12.05.2: a proxy flag turns false 90 days after the last sighting ([`61343fb`](https://github.com/vpndetection-io/sdk-zig/commit/61343fb8a6da6d894416298140d615f8475de30b))

## 5.1.0 - 2026-12-05

### Features

- ISP Proxy IP: is_ispproxy and ispproxy on every answer ([`f481da8`](https://github.com/vpndetection-io/sdk-zig/commit/f481da88a8ec8b44304be8140f3102f1d4490c27))

## 5.0.0 - 2026-11-29

### Breaking changes

- Raise quota_exceeded for a capped answer, drop trial_expired, and make is_vpn and the AS's type optional ([`2868b41`](https://github.com/vpndetection-io/sdk-zig/commit/2868b415cb61bc70f7837887e68f63d9c5077aa6))
- Drop vpn.method ([`bfe97a6`](https://github.com/vpndetection-io/sdk-zig/commit/bfe97a66dda78245c0349f89f3e2695fbfae1b19))

## 4.21.0 - 2026-11-29

### Features

- Read an answer without is_vpn, as a free key past the day's full answers gets ([`045798b`](https://github.com/vpndetection-io/sdk-zig/commit/045798b4371997136fec0cebb59f239632920a0e))

### Fixes

- Name the free plan and its day's full answers as the API does ([`d6a93ad`](https://github.com/vpndetection-io/sdk-zig/commit/d6a93adf2d471247fbce08e5ec65bc3a375f28a9))
- Say what can end a spent trial's cached answer ([`1929d39`](https://github.com/vpndetection-io/sdk-zig/commit/1929d39b87e9114c46c67971938ed74babde0fe5))
- Re-pin the spec to 2026.11.27, and drop the renewed trial from a comment ([`44718ba`](https://github.com/vpndetection-io/sdk-zig/commit/44718baffd115af129b305f69d248ad03e9e6223))

## 4.20.0 - 2026-11-27

### Fixes

- Read a keyless answer without the AS's type ([`f3554c9`](https://github.com/vpndetection-io/sdk-zig/commit/f3554c9f1cd83a92e039b7fdff84cf8c0aa6696a))

## 4.19.2 - 2026-11-26

### Fixes

- Refuse a user agent on the entitlement call ([`3def0f5`](https://github.com/vpndetection-io/sdk-zig/commit/3def0f59ab41bbba2eae33057a01892c7c28e187))

## 4.19.1 - 2026-11-25

### Fixes

- README: one paid plan, Data; the entitlement example names it ([`07e0200`](https://github.com/vpndetection-io/sdk-zig/commit/07e02005776071fe10ad5db53f30f72fc25d7a5d))
- Docs: the entitlement plan's example key is the Data plan's ([`0f9d72b`](https://github.com/vpndetection-io/sdk-zig/commit/0f9d72bc9262e0c70f607180992b10d019eac79a))
- Spec 2026.11.25: doc comments name a paid plan, the entitlement example the Data plan ([`763d10e`](https://github.com/vpndetection-io/sdk-zig/commit/763d10e370a97689f9ab6447b7746f1db0a1f3dd))

## 4.19.0 - 2026-11-24

### Features

- Send a visitor's user agent with a lookup, myIp or a batch ([`1709626`](https://github.com/vpndetection-io/sdk-zig/commit/170962603b039ed4c29ae6ec628b224b95e8cc77))

### Fixes

- Refuse a malformed first or last day on six more details ([`e6e828a`](https://github.com/vpndetection-io/sdk-zig/commit/e6e828a1ee5fa8232d2577a50ef4307b2614b166))

## 4.18.0 - 2026-11-22

### Features

- Read is_bot on every answer, and bot, whose bot it is, on a paid plan's ([`3548d17`](https://github.com/vpndetection-io/sdk-zig/commit/3548d17fcf33659baa44102fe3060df1ffbe2007))

### Fixes

- Require the AS's country and RPKI status, as the API always sends them ([`329da9e`](https://github.com/vpndetection-io/sdk-zig/commit/329da9e4973d0555a614ac652c156b8e83300895))
- Refuse a database summary or checksum digest sent as null or left out ([`0c26c70`](https://github.com/vpndetection-io/sdk-zig/commit/0c26c70cbf66fd7509ef2f6a73196363eef30b0b))

## 4.17.1 - 2026-11-21

### Fixes

- Re-pin the spec: an AS always carries its country and RPKI status ([`fc9fc02`](https://github.com/vpndetection-io/sdk-zig/commit/fc9fc021f55541f3a60c385b1f073ad5b3aca428))

## 4.17.0 - 2026-11-20

### Features

- Read the network, service, company and abuse members of a paid answer ([`abfe424`](https://github.com/vpndetection-io/sdk-zig/commit/abfe42415750c0b61945e67dab5942969453f632))

### Fixes

- Cache a spent trial's or a reached cap's answer for a minute at most ([`49c120f`](https://github.com/vpndetection-io/sdk-zig/commit/49c120fe80529232bcae2c34b27a790bfe1d55a5))
- Describe the free plan's usage as its trial, with no period ([`09eaf6d`](https://github.com/vpndetection-io/sdk-zig/commit/09eaf6d077601aded51f4e4f333383d4384d7913))

## 4.16.1 - 2026-11-19

### Fixes

- Re-pin the spec to 2026.11.18: a key over plain HTTP is refused ([`0559b50`](https://github.com/vpndetection-io/sdk-zig/commit/0559b5075c48b832aa34497610aa26f08169ead2))

## 4.16.0 - 2026-11-18

### Features

- Read cap_reached past a paid plan's overage cap, and re-pin the spec ([`8e53c6d`](https://github.com/vpndetection-io/sdk-zig/commit/8e53c6db58d2f5cdb8a2f785ca5a5cbe3bdbeec5))

## 4.15.0 - 2026-11-17

### Features

- Read the plan's name, and pin vocabulary values handed back as served ([`e9cf935`](https://github.com/vpndetection-io/sdk-zig/commit/e9cf935b68f2100c3d44e6dfd4a3a16f149cc701))

## 4.14.0 - 2026-11-14

### Features

- Re-pin the spec to 2026.11.14: is_bogon on every answer, and provider_name beside each provider ([`efc3347`](https://github.com/vpndetection-io/sdk-zig/commit/efc334797343575ac3925fbddbcf2d6011bd864b))

### Fixes

- Re-pin the spec to 2026.11.12: plainer words on the 401 and the batch rate limit ([`2932897`](https://github.com/vpndetection-io/sdk-zig/commit/29328979deec70d3ed32a9fece03b356cef72ff3))
- Say that a batch request of one address is answered as its lookup ([`f4a3bfb`](https://github.com/vpndetection-io/sdk-zig/commit/f4a3bfb790c296fbce0e7bff3cf652edc9a4bb6b))

## 4.13.1 - 2026-11-11

### Fixes

- Say the free plan's daily trial and Unlimited, the free plan, and re-pin the spec ([`ab87964`](https://github.com/vpndetection-io/sdk-zig/commit/ab8796460547c0c92de7fb34c5a13559902a4db2))

## 4.13.0 - 2026-11-11

### Features

- Add trial_expired for a trial key's answers, and re-pin the spec ([`3fd5eca`](https://github.com/vpndetection-io/sdk-zig/commit/3fd5ecaf9bfe15858e0d857d2bfecfd7cbc8b343))

## 4.12.2 - 2026-11-11

### Fixes

- Name the Unlimited tier and its terms, and re-pin the spec ([`a71af5b`](https://github.com/vpndetection-io/sdk-zig/commit/a71af5b7d053b11fd59c14426a7c55985c8236c8))

## 4.12.1 - 2026-11-11

### Fixes

- Re-pin the spec's 2026.11.11 rebuild: plainer words on lookups without a key ([`50ce776`](https://github.com/vpndetection-io/sdk-zig/commit/50ce7764380ad15e5559531b0b3e80dec62e0413))

## 4.12.0 - 2026-11-11

### Features

- Re-pin the spec to 2026.11.11: a lookup without a key answers more ([`d0998de`](https://github.com/vpndetection-io/sdk-zig/commit/d0998ded7868fa0ee68b894a9f3fe468052c40cb))

## 4.11.0 - 2026-11-07

### Features

- Download the build a database.updated webhook names ([`39ebae0`](https://github.com/vpndetection-io/sdk-zig/commit/39ebae0ea7162d140d16f29e89219bb9595d4055))

### Fixes

- Re-pin the spec to 2026.11.05: the download's build parameter ([`a8ee889`](https://github.com/vpndetection-io/sdk-zig/commit/a8ee8892f37a1d8f6cb99904fe40efe92abc7a65))

## 4.10.3 - 2026-11-05

### Fixes

- End a device poll once its wait runs to the deadline ([`1e69ee4`](https://github.com/vpndetection-io/sdk-zig/commit/1e69ee47b3ba6a6df09dfddf33765611ceb9ccf1))

## 4.10.2 - 2026-10-28

### Fixes

- Read a date-time whose T or Z is lowercase ([`08bdc44`](https://github.com/vpndetection-io/sdk-zig/commit/08bdc44f69756243c27ad3be7e7c6c3fcf70c71b))

## 4.10.1 - 2026-10-26

### Fixes

- Re-pin the spec to 2026.10.25: Retry-After on myip's 429 ([`b1ff514`](https://github.com/vpndetection-io/sdk-zig/commit/b1ff514005009f35d7a71cb4bbc85ddf051a729f))

## 4.10.0 - 2026-10-24

### Features

- Add oauth().register, for RFC 7591 dynamic client registration ([`3ae80da`](https://github.com/vpndetection-io/sdk-zig/commit/3ae80da3f1478413520d8250543c1f46791fc179))

### Fixes

- Refuse a numeric string, a malformed date or a missing required member ([`28d8d91`](https://github.com/vpndetection-io/sdk-zig/commit/28d8d917de149f3f2de28623b1831342a918cfec))

## 4.9.0 - 2026-10-20

### Features

- Read open on databases and downloads ([`cd4377e`](https://github.com/vpndetection-io/sdk-zig/commit/cd4377e02a52d734dbff80051b3caae7040c8447))
- Add location and asn to lookup results, a bogon's included ([`0a9ca38`](https://github.com/vpndetection-io/sdk-zig/commit/0a9ca3886f465a1e96e1d5e3e32a5726b291f486))

## 4.8.0 - 2026-10-19

### Features

- Re-pin the spec to 2026.10.19: num_ports and num_proxies in the pubproxy detail ([`df7a5b2`](https://github.com/vpndetection-io/sdk-zig/commit/df7a5b206eaa970f09b940ab76be34e3f50bcd16))

## 4.7.0 - 2026-10-18

### Features

- Re-pin the spec to 2026.10.18: is_pubproxy and the pubproxy detail ([`8e2a96c`](https://github.com/vpndetection-io/sdk-zig/commit/8e2a96c21b18316f3dac66781a6612ccb96ebae8))

## 4.6.0 - 2026-10-17

### Features

- Re-pin the spec to 2026.10.16: dynamic client registration ([`e4a4843`](https://github.com/vpndetection-io/sdk-zig/commit/e4a48439851b671df91ac2aa244f82d63c07c875))
- Build and test on Zig 0.17.0 as well ([`c08f4b2`](https://github.com/vpndetection-io/sdk-zig/commit/c08f4b21d674c5c47a4fd52d0078e327bc1bd691))

## 4.5.5 - 2026-10-16

### Fixes

- Re-pin the spec to 2026.10.15: descriptions in US spelling ([`29c3527`](https://github.com/vpndetection-io/sdk-zig/commit/29c3527f3f63046ffbcde35e963d508162a14605))

## 4.5.4 - 2026-10-15

### Fixes

- Retry an unreadable answer to OAuth discovery and device authorization ([`c421a29`](https://github.com/vpndetection-io/sdk-zig/commit/c421a2955b6b697eb56e6d4c8a8dd85fd9d944de))

## 4.5.3 - 2026-10-11

### Fixes

- Read Retry-After as digits or an RFC 9110 date in GMT ([`e72d9d3`](https://github.com/vpndetection-io/sdk-zig/commit/e72d9d39370dea46d93c5e5b5ec86762d911aa63))
- Refuse a key holding a control character, and retry an unreadable 2xx ([`7cf56c9`](https://github.com/vpndetection-io/sdk-zig/commit/7cf56c972444e70c5589f218ecf85b04fc2a16e1))
- Clear the integration runner's package cache before each fetch ([`18c4a70`](https://github.com/vpndetection-io/sdk-zig/commit/18c4a70eb38b06c3fb8764fe992b5ee63fa8a3e0))

## 4.5.2 - 2026-10-10

### Fixes

- Re-pin the spec to 2026.10.09: rotating a key needs apikeys.reveal ([`9aa7c28`](https://github.com/vpndetection-io/sdk-zig/commit/9aa7c2836a97e112d20efe266468c0cdc356f7ef))

## 4.5.1 - 2026-10-04

### Fixes

- Re-pin the spec to 2026.10.03: metadata needs no license ([`f8524e2`](https://github.com/vpndetection-io/sdk-zig/commit/f8524e20ef9e3103731a84b4c4772c232b24086a))

## 4.5.0 - 2026-10-03

### Features

- Add the authorization code sign-in, with PKCE ([`37758e4`](https://github.com/vpndetection-io/sdk-zig/commit/37758e4f990a59690485d04986f1f100b6f83fdc))

## 4.4.2 - 2026-10-03

### Fixes

- Share one request per address across lookups and batches ([`c40ee03`](https://github.com/vpndetection-io/sdk-zig/commit/c40ee0394c5a0a054340450b80566859400311e4))

## 4.4.1 - 2026-09-30

### Fixes

- Judge an IPv4-mapped address as the IPv4 address it carries ([`9525491`](https://github.com/vpndetection-io/sdk-zig/commit/9525491a07d8fc42fff554379327d6130d74ae2b))
- Recognize 26 more reserved ranges as bogons, as the API does ([`4dc1fd8`](https://github.com/vpndetection-io/sdk-zig/commit/4dc1fd8eb449c05e825c9ff047d4f19565ad166f))

## 4.4.0 - 2026-09-27

### Features

- Re-pin the spec to 2026.09.26, adding client_id_metadata_document_supported ([`a755063`](https://github.com/vpndetection-io/sdk-zig/commit/a755063e66c86355db59cdb62ed1ba30d9bcaf11))

## 4.3.3 - 2026-09-26

### Fixes

- Refuse an impossible timeout before a bogon, a cached answer or a wait ([`4a586b4`](https://github.com/vpndetection-io/sdk-zig/commit/4a586b4c2e26254d89242e645b7a7b9bfe1975df))
- End the poll's sleep at its deadline, and saturate slow_down ([`be73793`](https://github.com/vpndetection-io/sdk-zig/commit/be73793386a35e3e742738fd227c8e78bd088e63))
- Wait out a Retry-After past 2^31 - 1 ms on the client's own backoff ([`7d3a3e1`](https://github.com/vpndetection-io/sdk-zig/commit/7d3a3e17e805b417ced4e326195b2ff72defaa63))

## 4.3.2 - 2026-09-22

### Fixes

- Re-pin the spec to 2026.09.21 ([`bc79636`](https://github.com/vpndetection-io/sdk-zig/commit/bc79636aecea9f3b0585342812e07a08d5b26483))

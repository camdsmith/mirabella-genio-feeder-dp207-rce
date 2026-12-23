# Mirabella Genio Pet Feeder with Camera — Root Command Injection via Tuya Data Point 207

A command injection in the main program of the Mirabella Genio Pet Feeder with Camera. One device setting, Tuya data point 207 (the feeding schedule), is pasted into a shell command and run as root. Anyone who can set that data point gets a root shell on the feeder.

| | |
|---|---|
| **Vendor** | Mirabella International Pty Ltd (Genio) |
| **Manufacturer** | SkyRC Technology Co., Ltd. (Petoneer) |
| **Product** | Mirabella Genio Pet Feeder with Camera. The manufacturer calls it the *Wi-Fi 3.7L Pet Feeder with Camera* |
| **Affected firmware** | `1.1.46`, the newest version offered to the tested unit as of 23 December 2026 |
| **Fixed firmware** | None. The manufacturer has announced no fix |
| **Component** | `/usr/bin/petoneer`, handler for Tuya data point 207 |
| **CVE ID** | Requested from VulnCheck — *pending assignment* |
| **CVSS 3.1** | 8.8 High — `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H` (CWE-78) |
| **Reported** | 30 September 2026 |
| **Vendor status** | No fix. The manufacturer's statement is reproduced in full below |

## The issue

The handler for data point 207 accepts a value when it is exactly 60 bytes long and differs from the value it last stored. It then builds this command and runs it as root:

```
mkdir -p /etc/jffs2/tuya.cfgs;echo '<value>' > /etc/jffs2/tuya.cfgs/schedule
```

The value sits between single quotes and is not escaped. A value containing a single quote ends the quoted text, and whatever follows is run by the shell. The buffer is bounded correctly, so this is a plain command injection, not memory corruption.

## What an attacker needs

This is **not** an attack by a stranger with no access. It needs one of two things:

- **Over the internet:** the email address and password of a Genio account that controls the feeder. The request is an ordinary setting change sent through the app's cloud service, which passes the malformed value to the feeder unchanged. Nothing else is needed: no developer account and no presence on the owner's network.
- **On the local network:** the feeder's IP address and its 16-byte local key. One control message to tcp/6668 carries the same value. The feeder announces its address and identifiers on the local network to anyone who listens, and the cloud hands the local key to the owner's account on request.

Both routes end at the same line of code. A check in the cloud service could close the first. Only a firmware change closes both.

In my tests the password was the only barrier on the internet route: signing in from a script, not from the owner's phone, asked for no code and no challenge. The app's code contains an optional two-step sign-in setting. I did not check whether the app shows it, whether a new sign-in alerts the owner, or whether repeated guesses are slowed down.

## Impact

An account is meant to give its holder the camera, the microphone and the feeding controls. This gives the same holder root on a Linux computer inside the owner's home network. Shown on a retail unit, with a control each time (test port closed before, open after, closed again afterwards):

- A shell running as `uid=0(root)` over the internet route on 30 September, 13 October and 23 December 2026, and over the local route on 13 October and 23 December 2026.
- From that shell the camera device is reachable, the stored password of the owner's Wi-Fi network is readable, so is the feeder's Tuya identity file, and the feeder has a route to the rest of the network.

What was not shown, and is not claimed:

- It is not unauthenticated.
- A shell opened this way does not survive a restart. Whether someone with root could make other changes that do was not tested.
- No video or audio was captured, and the Wi-Fi password was not read out or used.
- One unit on one firmware version was tested. The program carries the Petoneer name; whether Petoneer-branded feeders or other rebrands run the same firmware has not been established.

## If you own one of these

There is no update to install. These steps reduce the exposure:

- **Treat anyone who can sign in to the Genio account as able to take over the feeder.** Remove people who no longer need access.
- **Use a password for the Genio account that is used nowhere else**, and turn on two-step sign-in if the app offers it.
- **Put the feeder on a guest or separate Wi-Fi network**, so it cannot reach your computers and phones and the Wi-Fi password it stores is not your main one.
- **Restarting the feeder ends a shell opened this way.** It does not undo anything else a person with root may have changed, and it does not prevent another attempt.
- **Reset it and remove it from your account** before selling it or giving it away.

## Proof of concept

[`genio_feeder_dp207_rce_poc.py`](./genio_feeder_dp207_rce_poc.py) covers both routes. It needs Python 3.10 or later with `tuya-mobile` and `pycryptodome` (`uv run` installs them), and it must be run on the same network as the feeder, because the proof is read back from the feeder itself.

```
python3 genio_feeder_dp207_rce_poc.py --email <account> --password <password> list     # show the account's feeders, change nothing
python3 genio_feeder_dp207_rce_poc.py --email <account> --password <password> check    # prove it and clean up
python3 genio_feeder_dp207_rce_poc.py --email <account> --password <password> shell    # root prompt; exit cleans up
python3 genio_feeder_dp207_rce_poc.py --route lan --device-ip <ip> --device-id <id> --local-key <key> check
python3 genio_feeder_dp207_rce_poc.py close                                           # close a leftover test shell
```

`check` confirms the test port is closed, sends the value, reads a root-owned marker file back, removes it and closes the test shell. It ends with `REPRODUCED` or `NOT REPRODUCED`.

The internet route signs requests the way the Genio app does. The app's two signing constants are not in this repository; the script takes them from `--app-key` and `--app-secret`. The local route needs neither.

Tested against a retail unit running firmware `1.1.46`.

## Disclosure timeline

| Date | Event |
|---|---|
| **2026-09-30** | Seven findings, this one among them, reported through Mirabella's vulnerability form. 90-day coordinated disclosure proposed. |
| **2026-10-01** | Mirabella acknowledged and asked for the full technical report. |
| **2026-10-14** | Full report, reproduction tooling and a recording sent. Mirabella acknowledged the same day. |
| **2026-10-20** | Manufacturer, through Mirabella: exploitation needs valid account credentials; the root-level access "goes beyond the device's intended functionality and warrants further investigation"; the Tuya software kit is end-of-life. |
| **2026-11-02** | Manufacturer: four of the seven findings are possible to fix; asked for the test method for this one. Sent on 4 November. |
| **2026-11-17** | Manufacturer: cannot verify the remote injection with the method supplied; no workable solution. Mirabella told that a CVE would be requested. |
| **2026-12-02** | Mirabella forwarded the manufacturer's signed statement, dated 30 November 2026. |
| **2026-12-23** | Re-tested on firmware `1.1.46` with the tooling as supplied to the vendor. Both routes still work. |
| **2026-12-23** | Published, with the manufacturer's statement. The manufacturer has stated its position and announced no fix. CVE ID requested from VulnCheck. |

## The manufacturer's statement

I offered to publish any statement the manufacturer wished to make, word for word. This is it, in full and unchanged. The original is a signed and sealed letter; the two notes in square brackets mark where the signature and the seal are.

> **SKYRC TECHNOLOGY CO., LTD.**
> Floors 4, 5, & 8, Building 4,
> Meitai Technology Park, Guanguang South Road,
> Guanlan, Longhua District,
> Shenzhen 518110, China
>
> **MANUFACTURER’S STATEMENT**
> **Product Security**
>
> | | |
> |---|---|
> | Manufacturer | SkyRC Technology Co., Ltd. |
> | Product | Wi-Fi 3.7L Pet Feeder with Camera |
> | Associated Application | Mirabella Genio App |
> | Date | 30/11/2026 |
>
> To Whom It May Concern,
>
> We, SkyRC Technology Co., Ltd., as the manufacturer of the Wi-Fi 3.7L Pet Feeder with Camera, hereby provide the following declaration regarding the product security.
>
> We take product security and user privacy very seriously.
>
> Following a review of the reported security concern, our engineering team has clarified that remote access to the device requires valid Genio account credentials.
>
> Users with valid account credentials are authorized to access the device's camera and microphone through the Genio App, in accordance with the product's intended functionality. The reported scenario does not demonstrate that an unauthorized party can remotely access the device without valid account credentials or bypass the existing account authentication mechanism.
>
> Therefore, the reported access scenario should be evaluated in the context of the existing account authentication and permission controls, rather than being interpreted as unrestricted remote access to the device.
>
> To help protect their privacy and device security, users are advised to keep their Genio account credentials confidential, use strong passwords, and avoid sharing their login information with others.
>
> We remain committed to protecting our users' privacy and continuously reviewing the security of our products and services.
>
> For and on behalf of
> SkyRC Technology Co., Ltd.
> Authorized Signature: [handwritten signature]
> Name: SZE HIU SHUN
> Title: General Manager
> Date: 30/11/2026
> Company Stamp/Seal: [red company seal]

The statement is right that the internet route needs valid account credentials. This write-up says the same, and so did the report. It leaves out what the account obtains (root, not the camera), the local-network route, which uses no account at all, and any fix.

## Credit

Found and reported by Cam Smith.

## Legal

This research was conducted against hardware I own, on my own network and my own account. It's published so owners of affected devices can understand and reduce their exposure.

Don't use any of this against equipment or accounts you don't own or have written authorisation to test. Doing so is likely a criminal offence in your jurisdiction.

# Private Caller: own VoIP for "Via my SIM phone" (server 1.9.0)

No VoIP provider is involved in this path.

```
Main phone (Private Caller)  --wss /ws-->  this server (Render)  <--wss /ws--  SIM phone(s) (PC Gateway)
          \_____________ direct WebRTC audio (Opus 20 ms, FEC, ~32 kbit/s) _____________/
                      (or through your TURN relay when NAT blocks direct)
```

* The server only does signalling: auth (APP_TOKEN), presence of every SIM phone (name, SIMs, busy, root/HD),
  pairing a caller with a SIM phone, relaying offer/answer/ICE, call state, keypad tones and hang-up.
* Any number of SIM phones and caller phones can be online. The caller picks one, or "Auto" picks the first free one.
* Keep-alive: server pings every 20 s and drops dead sockets; apps ping every 15 s and reconnect in 2-3 s.
  A socket blip mid-call does not end the call: the audio is phone-to-phone, and the apps re-attach (`link_resume`, `gw_register`).
* Telnyx is optional. Only `APP_TOKEN` is required to boot. Without Telnyx settings, Telnyx routes answer 503.

## Environment

| Var | Needed | What |
|---|---|---|
| APP_TOKEN | yes | same token as in the apps |
| TURN_URLS | optional | e.g. `turn:1.2.3.4:3478?transport=udp,turn:1.2.3.4:3478?transport=tcp` |
| TURN_USERNAME / TURN_CREDENTIAL | with TURN_URLS | relay login |

Free STUN (Google, Cloudflare) is always sent. Two phones on Wi-Fi usually connect directly.
On mobile data / carrier NAT add a TURN relay:

* Own relay: run `turn-setup.sh` on any small Ubuntu VPS (it installs coturn and prints the 3 env values).
* Or a hosted TURN (e.g. Cloudflare Realtime TURN, Metered.ca free tier): paste its URL/user/pass into the same 3 vars.

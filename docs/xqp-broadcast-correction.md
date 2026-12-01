# XQP2P LAN discovery correction

The first physical X5 test sent unicast UDP/32108 LanSearch only. The published cam-reverse iLnk example normally uses broadcast to the local subnet. A camera can decline unicast while accepting broadcast; the earlier result cannot distinguish this from cloud-only firmware.

The next experimental LAN connector sends one 4-byte LanSearch to BOTH the explicitly confirmed camera IP and the broadcast address of the one local adapter whose subnet contains that IP. Socket binding uses that adapter's IPv4 address. A reply must originate from the exact configured camera IP before any further protocol traffic; credentials are never broadcast. The change does not contact arbitrary hosts beyond the user's own LAN.

If neither request works, the outstanding task remains mapping the Vue990 internal primary/secondary IDs from the account-facing VUID and selecting its proper cloud rendezvous transport. VEEPAI/HLP2P and CS2 are possibilities; merely seeing XQP2P symbols in the APK is not proof this device uses them. Do not present local discovery as independent-cloud success.

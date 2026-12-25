## SecureBoot

A firmware update that is checked before it is installed: a certificate authority, a tester that signs, and an ECU that verifies. Everything runs on a laptop.

| Program | Job |
|---|---|
| `pki.py` | Certificate authority. Signs certificate requests; never sees the private key of the tester |
| `digitalsignature.py` | Tester. Makes its own key, gets a certificate, signs the firmware, sends it |
| `ecu.py` | ECU. Checks the certificate, the signature, every chunk and the version, then installs |
| `secure_update.py` | The checks themselves, about 150 lines |
| `testerwebpage/` | The tester as a web page |

### Try it
```bash
pip install -r requirements.txt
python pki.py                                  # terminal 1, creates keys/ca_cert.pem
python ecu.py                                  # terminal 2
python digitalsignature.py firmware.uf2 --version 2   # terminal 3: "installed version 2"
python digitalsignature.py firmware.uf2 --version 1   # "rejected: version 1 is older ..."
```
`python -m pytest tests` plays eight attacks and more: a changed bit, a repaired hash, swapped or missing chunks, a false version, a foreign or expired certificate, an old version. All must be rejected.

### What it is not
- It is a secure *update* over the network in simulation. The boot step itself (ROM code, keys in an HSM or in fuses) needs hardware and is not here.
- The connection is signed, not encrypted: others can read the firmware, but not change it.
- The certificate authority gives a certificate to everybody who asks. A real one must check who is asking.

### Older experiments
`ecu/` and `pico w/` are the first attempts, kept for the record. `ecu/` encrypts the hash with the public key, so it finds transmission errors, but everybody who has the public key could make a valid package. The `.pem` files in this repository are public demo keys: never use them.

![image](https://github.com/krishnakumarbhat/SecureBoot/assets/79183768/73357402-4457-4676-940a-dc23d52c6ee6)

[securebootdigitalsignature.pdf](https://github.com/krishnakumarbhat/SecureBoot/files/11947608/securebootdigitalsignature.pdf)


as shown in above pdf this prcess was sucessfull in laptop but need to impliment HSM for this using pico due lack of crypto library and capability of pico w chip i was unable to do so # pico # file in this repo has code that i tried in pico but i can't encrypt the chunks so this is future project


![image](https://github.com/krishnakumarbhat/SecureBoot/assets/79183768/73018fc5-22fc-4c2c-a636-7806463b88bc)


![Secure Boot](https://github.com/krishnakumarbhat/SecureBoot/assets/79183768/e468bcc9-8513-464c-81cf-f914274904de)

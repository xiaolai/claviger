# Personal Password Management Security Strategy

Memorize one passphrase. Generate a unique random password for every other account. Put a phishing-resistant second factor on the few accounts that can reset the rest. Write down how to get back in, on paper, before you need it.

This is a strategy for everyday accounts and for people who run their own domains, keys, and backups. It is not a product tour. Claviger is one way to carry it out. Any manager that generates random passwords, binds them to the real domain, and lets you keep an encrypted copy you control can follow the same plan.

Claviger v1.0.10. The same text is published at <https://claviger.pro/guide>.

## 1. Why human memory and clever patterns fail

You do not have a memory problem. You have an attacker who does not guess. They replay passwords that already leaked.

**Credential stuffing.** When a site is breached, the dump is an email address plus a password, or a hash that later gets cracked. Automated tools try that pair against mail, banks, Apple, Google, Amazon, and GitHub. If your forum password is also your mail password, the forum breach is a mail breach. A unique password stops the pivot. That site is still lost. Nothing else has to be.

A close variant does not save you. `LinkedIn2012!` and `LinkedIn2013!` are the same secret to a ruleset. The tool capitalizes, appends the year, and adds the exclamation mark without anyone studying your personality.

**Breach lists are permanent.** Have I Been Pwned and the private combo lists built from old dumps mean a password that appeared once is public forever. Collection #1 (2019) was only the famous bundle. Smaller dumps land every week. "I changed one character" still matches a rule. Check the password against a breach list. Do not check your feeling about it.

**Rainbow tables, then the thing that replaced them.** A rainbow table is a precomputed map from a fast, unsalted hash (old MD5 or SHA-1) back to a password. A unique salt per user makes those tables miss, because the hash is no longer a function of the password alone. Sites that still use a fast hash, or no salt, remain cheap to crack. Everyone else gets attacked with wordlists plus rules: RockYou and its successors, real leaked passwords, and mutation rules that try `Password1`, `Password1!`, leet spellings, and keyboard walks. That is ordinary hashcat and John the Ripper work. You do not need to run it to understand the result. The guess list is not "anything you might have chosen." It is "anything a person usually chooses," tried at machine speed.

**Patterns that feel private and are not.**

- Site name plus a year plus a symbol: `Amazon1984!`
- One base password plus the site name
- A sentence reduced to initials, reused everywhere
- Keyboard walks: `1qaz2wsx`, `qwerty123`
- Seasonal rotation: `Summer2024!`, then `Fall2024!`
- `P@ssw0rd!`, which satisfies a composition policy and almost none of the entropy

A ruleset produces these from a short dictionary. The attacker does not need to know you.

**The rule.** Every account gets its own random password from the manager. Sixteen characters or more when the site allows it. A five-word random passphrase only when a person must type it (a device login, a shared kiosk). You do not memorize account passwords. You do not "improve" a generated one. You do not keep a clever system in your head as the backup plan. That system is the thing a breach list already models.

The comic passphrase `correct horse battery staple` is in those lists now because the comic is famous. Do not use it. Do not use any phrase you read, including phrases in this guide.

Human memory is for one secret: the vault passphrase. Everything else is a record.

## 2. The one-passphrase architecture

You memorize one high-entropy passphrase. It unlocks the vault. The vault holds the unique passwords.

**Roll it. Do not compose it.** Taste is low entropy. Dice are not. Use the EFF long wordlist, 7,776 words, five dice per word, or the original Diceware list of the same size. Roll physical dice. Do not let a website roll for you. Do not swap a word because it "sounds like you." If you reject rolls for style, you shrink the list, and an attacker who models your taste is closer than the math says.

Each word from a 7,776-word list is log2(7776), about 12.9 bits.

| Words | Bits, about | What to do with it |
| --- | --- | --- |
| 4 | 51.7 | Too small for a stolen vault file. A fast hash falls to a serious attacker. |
| 5 | 64.6 | The floor, and only with a memory-hard key derivation function. Prefer six. |
| 6 | 77.5 | Use this for the vault. |
| 7 | 90.5 | Use this if the same phrase also protects something with a fast hash. |

Each extra bit doubles the number of guesses. Four words is not "almost" six words. It is about 2^26 times smaller, tens of millions of times.

**Complexity theater.** `P@ssw0rd!` has a symbol, a digit, and mixed case. A bad policy will accept it. Entropy is the size of the set you actually chose from, not the size of the set the form allows. A dictionary word plus the substitutions everyone uses is still a dictionary word, plus a few bits. Six random words look plain and are much harder.

NIST SP 800-63B-4 (August 2025) says the same thing in requirements language. A password used as the only factor must be at least 15 characters. Passwords used only as part of multi-factor authentication must be at least 8. Verifiers should allow at least 64 characters, should accept spaces, must not impose composition rules (uppercase, digit, symbol), and must not require routine rotation. They must reject passwords on a blocklist of common, expected, or breached values, and they must force a change when there is evidence of compromise. Length, a blocklist, and a password manager beat "must include a symbol."

**What the passphrase protects.** The vault does not store it. A stolen file gives the attacker:

1. A random salt, so two people with the same passphrase do not produce the same key, and a precomputed table misses.
2. The key-derivation parameters.
3. Ciphertext.
4. An authentication tag.

They still have to guess the passphrase. That guess is offline. Nobody locks them out after ten tries. This is why the master passphrase is a different problem from a website password. The website can rate-limit. The file cannot.

**Argon2id.** It won the Password Hashing Competition. Argon2id mixes Argon2i's resistance to side channels with Argon2d's resistance to time-memory tricks used by GPUs. It is memory-hard: every guess allocates a large block of RAM. A GPU's many cores then fight over memory instead of each racing ahead. The knobs are iterations (time), memory (mebibytes), and parallelism.

A new Claviger `.claviger` vault uses that default when you do not pass your own parameters: Argon2id, 3 iterations, 64 MiB of memory, parallelism 4. The same numbers are the Apple vault default (`LocalVaultKDF.defaultArgon2id`) and the native core default. The file is then an AES-256-GCM envelope. Leave the defaults unless you already know which client will refuse a higher memory setting. Six random words matter more than a fourth iteration.

**AES-256-GCM.** This is authenticated encryption. AES-256 is the confidentiality layer. A 256-bit key is not the weak part. Your passphrase is. GCM adds a tag, so a flipped bit, a truncated file, or a header swapped from another vault fails to open. You do not decrypt into garbage that looks a little like your accounts. Associated data binds the header (format, version, KDF parameters, salt) to the ciphertext.

**Keyfile, if you use one.** A `.clavigerkey` is mixed into the salt. It helps when the vault file leaks and the keyfile does not: a sync folder someone else can read, a backup you left on a desk. It does nothing when both files sit in the same Downloads folder. If you enable it, the paper kit has to say where the second copy of the keyfile lives.

**What this does not stop.** A strong passphrase does not stop a phishing page you type it into. It does not stop malware on a machine where the vault is already unlocked. It does not stop you from approving a sign-in prompt you did not mean to approve. Its job is narrower, and enough: a stolen vault file stays unreadable.

**How to memorize it without a circular backup.** Write the six words on paper. Read them aloud twice a day for three days. On day four, unlock from memory. Keep the paper in the emergency kit in section 5. Do not store the passphrase in the vault it opens. Do not store it in a notes app that syncs to the same account the vault depends on.

## 3. The 3-tier account model

Not every account deserves the same ceremony. Spend real attention where a takeover ruins the others. Generate and forget the rest.

### Tier 0, crown jewels

These accounts reset other accounts, move money, or take your name.

- Primary email. If this falls, the attacker resets the bank, the Apple ID, and the vault's recovery address.
- Apple ID, Google Account, Microsoft Account. They own the phones and the drive where a vault file syncs.
- Domain registrar and DNS. Losing DNS means losing every site you own, plus mail routing.
- Bank, brokerage, tax authority, and any crypto exchange you would actually miss.
- The password manager's own account, if you use a hosted one. For an offline file, the crown jewels are the passphrase and the backup locations.
- The mobile carrier account. The phone number is an authentication factor whether you wanted that or not.

Tier 0 rules:

- Unique random password, 20 characters or more, or the longest the site will take.
- Phishing-resistant second factor: a passkey or a hardware security key. TOTP if that is the best they offer. SMS only when the site gives you no other switch, and then you replace it.
- Recovery codes printed into the paper kit the day you turn the second factor on.
- No password in a chat thread. A joint bank login is still Tier 0. Give each person their own vault entry, or use the sealed-envelope procedure in section 5.
- Once a year, read the recovery email, recovery phone, and active sessions. Attackers add a quiet second recovery address and wait.

### Tier 1, daily services

Work single sign-on, GitHub, Amazon, medical portals, utilities, social accounts under your real name.

- Unique random password, generated, filled by the manager.
- TOTP or a passkey. SMS only as a bridge you mean to remove.
- Saved with the real `https://` URL, not a bookmark you retype.

### Tier 2, disposable and low stakes

Newsletters, one-off forums, trials, shops you will not return to.

- Unique random password anyway. Generation is free. Reuse is how a forum breach becomes a Tier 1 problem.
- An email alias (SimpleLogin, Firefox Relay, iCloud Hide My Email, or a catch-all on a domain you control) so a spam list does not reveal your primary address.
- No SMS. No real phone number. No recovery path that depends on anything except the vault.
- Keep them in the same vault. A second "junk" vault is a second passphrase you will forget. Use a folder or a tag.

**Promotion.** The moment a Tier 2 account can spend money, reset a Tier 0 account, or publish as you, it becomes Tier 1. Change the password when you promote it. Do not add 2FA on top of a password that may already be in a dump and call that an upgrade.

**Demotion is rare.** Do not downgrade a bank because you rarely log in. Dormant crown jewels are how people discover a recovery address they no longer control.

## 4. 2FA and passkeys, demystified

A second factor has to prove something the password does not. If both factors are "a code I can read to a stranger," you have one factor with extra steps.

**SMS fails in ways you cannot see.**

- SIM swap. Someone convinces the carrier, or a store employee, to move your number onto their SIM. Your phone goes dark. Theirs receives the bank's text. This is a common path into email, crypto, and public social accounts that have money attached.
- Port-out. Same result, different carrier. An account number plus a weak carrier PIN is often enough.
- SS7. The old signaling network between carriers has been abused to intercept SMS in transit. You may not see a failed delivery. This is a smaller set of attackers than SIM-swap crews. It is still the wrong factor for a mailbox that resets your bank.
- The text also lands on the lock screen, in message backups, and in the cloud account that stores those messages. If that Apple or Google account is weaker than the bank, the bank is weaker than you think.

Set a carrier PIN and a port freeze where the carrier offers one. That raises the price of a swap. It does not make SMS a good factor. Treat SMS as "better than nothing this week," and replace it.

**TOTP.** The site and your authenticator share a seed. Both compute a short code from the time (RFC 6238, usually 30 seconds). TOTP stops replay of old breach passwords. It does not stop a live phishing proxy. The fake site asks for the code, you type it, they submit it before it expires. Toolkits that do this are widespread. The defense is not a longer code. The defense is refusing to type codes into sites you reached from a message.

**Where the seed lives.**

|  | Seed stored in the password vault | Separate authenticator app |
| --- | --- | --- |
| Daily use | One unlock can fill the password and the code. | Two apps, two searches. |
| Phishing | Still phishable if you type the code into a lookalike. | Still phishable. |
| Stolen unlocked session | Password and TOTP arrive together. One factor in practice. | The attacker needs both apps. A real split, until both are open on the same machine. |
| New phone | Restoring the vault restores the codes. | A phone with no authenticator backup locks you out of every TOTP site. |
| Vendor breach of the authenticator | The seed is inside your vault file, under your passphrase. | A cloud authenticator can be its own honey pot. LastPass's 2022 incident copied authenticator seeds along with vault backups. See section 7. |

Opinion, plainly: store TOTP in the vault for Tier 1 and Tier 2. The availability win is real, and those accounts are not worth a second app you might lose. For Tier 0, prefer a passkey or a hardware key. If the site offers only TOTP, store the seed in the vault and print the recovery codes. A separate authenticator is worth the split only when you have tested an encrypted backup of it. Splitting without a backup is how a broken phone becomes a week of support chats.

Do not photograph the enrollment QR into a camera roll. Camera rolls sync.

**Passkeys (FIDO2 / WebAuthn).** A passkey is a key pair. The site stores the public key. Your device or vault stores the private key and signs a challenge only after you unlock (biometrics or a device PIN). The property that matters is origin binding.

The browser tells the authenticator the real origin, `https://github.com`, not the words on the page. The signature covers that origin. `https://github.com.evil.example` cannot ask your GitHub passkey to sign. A lookalike letter (a Cyrillic `а`, U+0430, in place of Latin `a`) is a different name, and the authenticator will not treat it as GitHub. There is no six-digit code to read to a caller. There is no SMS to intercept.

That stops the proxy kits that beat TOTP. It does not stop malware that drives a browser already sitting on the real site, if you approve the prompt without looking. It does not help a site that never offered a passkey and still accepts a password.

Practical rules:

- Create a passkey on every Tier 0 account that allows one. Then remove SMS as a sign-in method if a test sign-in still works without it.
- Keep two passkeys on Tier 0 when the site allows more than one: this phone and a hardware key, or two hardware keys. One passkey on one phone is a lockout with a wash-cycle timer.
- Synced passkeys (iCloud Keychain, Google Password Manager) survive a lost phone and inherit that cloud account. This is why Apple and Google are Tier 0. A hardware key does not sync. Buy the second key before you need it.
- Leave a random password on the account until a second device has signed in with the passkey and the recovery codes are in the paper kit. Then keep that password long and random, unused, so a phishing page that only asks for a password gets a secret you can throw away. Disable password login if the site lets you.
- "Sign in with Google" or "Sign in with Apple" is fine for Tier 2. For Tier 0, and for Tier 1 you need during an outage, also keep a direct passkey on the service. A locked Google account should not be a total outage.

## 5. Zero-lockout recovery and the paper emergency kit

The usual failure of a good password manager is not a clever attacker. It is a dead phone, a house fire, and a passphrase you almost remember. Plan for the day you are tired.

**Recovery codes.** When you enable 2FA or passkeys, the site shows single-use backup codes. They skip the second factor. Treat them as passwords.

- Save them the same day. "Later" is how lockouts happen.
- Put a copy in the vault item's notes, and a copy on paper for every Tier 0 account.
- Do not keep the only copy inside the vault. The day you need a code may be the day the vault will not open.
- Each code works once. After you use one, generate a new set and update both copies.

**3-2-1 for the encrypted vault.**

- 3 copies of the ciphertext.
- 2 kinds of storage. Laptop disk and a USB drive, or disk and a sync folder plus the paper sheet.
- 1 copy somewhere else. Another building, a trusted person's house, a safe deposit box, a drive that does not live in the laptop bag.

The file is encrypted. A lost copy is not a breach if the passphrase and the keyfile are not in it. Losing every copy is a lockout. A sync folder (iCloud Drive, Syncthing, a NAS) counts only after a second device has opened that copy. A sync that quietly paused is not a backup.

Test once: copy the file to another device, unlock with the passphrase from memory, read one Tier 0 item. Put the test copy where you will find it again.

**Family access without a live hole.**

Do not tape the passphrase to the monitor. Do not put it in a shared note. Do not leave the vault unlocked because someone else in the house might need it.

A pattern that stays closed until it is supposed to open:

- The vault file may sit in a household folder. Without the passphrase it is an opaque file.
- Write the passphrase and the keyfile location on paper. Seal it. Put it where an executor can get it and a burglar will not: a safe, a lawyer, a sealed envelope that is not next to a note labeled "passwords."
- Some hosted managers offer emergency access with a waiting period. Seven days is a reasonable start. You can deny the request if you are alive and did not ask. Use the wait. Zero wait is a second user with live access, which is a hole.
- A local `.claviger` file has no server to approve a request. The sealed paper plus the off-site copy is the mechanism. Tell one person that the envelope exists and where it is. Do not recite the passphrase "so someone knows." Spoken copies change and leak.
- When you change the passphrase, replace the envelope. An envelope with the old words is a lockout with extra steps.

Do not put a full plaintext password list in the kit. Do not photograph the kit into Photos. Do not email the codes to yourself.

### Emergency kit checklist

Print this section. Write the blanks by hand. Store the paper. Do not type this sheet into a computer.

**Identity**

- Owner
- Date prepared
- Vault file name (`.claviger`, or the account email if the vault is hosted)
- Six-word passphrase, handwritten
- Keyfile in use? Yes or no. If yes, two locations of the keyfile copy
- Location of vault copy 1
- Location of vault copy 2
- Location of vault copy 3 (off-site)

**Tier 0 recovery codes. Check the box and write the date.**

- [ ] Primary email
- [ ] Apple ID, Google Account, or Microsoft account (each one you rely on)
- [ ] Domain registrar and DNS
- [ ] Bank and brokerage
- [ ] Carrier PIN or port freeze
- [ ] Hardware key serial numbers, and where the spare key is

**People**

- Who knows this envelope exists
- Where the sealed envelope is
- Waiting period, if emergency access is turned on
- Date a restore last succeeded

**If you find this sheet**

1. It unlocks the vault. It is not a list of bank passwords.
2. Open the vault file from the location above with the handwritten passphrase.
3. Use a recovery code only for the account named on it, then generate a new set and write it down.
4. If you are not the owner, do not browse the vault. Hand the sheet to the person named above, or wait out the agreed period.

## 6. AutoFill as a phishing defense

People are bad at URLs. Attackers register `paypa1.com` (a digit one), `paypal.com.secure-login.example`, `arnazon.com`, and international lookalikes where a Cyrillic letter replaces a Latin one. The address bar sometimes shows the trick. Most people never look. A manager that matches on the label you see will fill the attacker's form.

Domain-bound AutoFill trusts the origin the browser or the OS reports, not the heading on the page.

- The vault item stores a URI, such as `https://www.paypal.com`.
- The credential provider or the extension asks the platform for this page's host.
- `paypa1.com` is a different registrable domain (eTLD+1). No fill.
- `paypal.com.evil.example` does not end in the registrable domain `paypal.com`. No fill.
- A homograph that is a different Unicode string does not match the name you saved. No fill.
- `http://www.paypal.com` must not receive a password saved for `https://www.paypal.com`. The scheme is part of the match. A downgrade is a reason to stop.

Claviger's shared policy crate does this check. Default matching is the registrable domain, scheme included, so `https://www.paypal.com` can fill `https://login.paypal.com` and cannot fill a lookalike. Stricter modes exist for an exact host, or an exact host plus path, when you want a Tier 0 item to refuse every other subdomain. Same-site subdomains are the remaining judgment call: `login.paypal.com` is normal, and a taken-over subdomain of a site you use is rare but real. Prefer the exact host for crown jewels when the item lets you set it.

**Where the check comes from.**

- OS credential providers (Apple AutoFill, Android Credential Manager, and the Windows equivalents) receive the app or the domain from the OS. The page's own JavaScript does not get to claim "I am PayPal."
- An MV3 extension sees the tab URL from the browser. It should fill only when that origin matches a saved URI. A menu that offers your bank password on every password field, including the attacker's, is a bug. Silence on a non-match is the feature.

**When AutoFill offers nothing, stop.** Check the URL before you search the vault and paste by hand. Hand-paste is the bypass. Phishing pages are often built so the manager does not recognize the fields, then they show a plain form and wait. The moment you paste, you opted out of the defense.

Habits that keep the defense:

- Save the real URL when you create the item. A blank URL can only be copied by hand, which is the weak path.
- Do not add the lookalike domain "just this once" so the fill works there. That arms the lookalike forever.
- After you migrate, turn off the browser's own password saving. Browser-saved passwords are a second vault, with the browser's matching rules, roaming with the browser account. Two vaults means one of them is forgotten and both of them can fill.
- An extension that may read all sites must still decide per page. Permission to see a URL is not permission to fill every URL.

## 7. Cloud vaults and offline-first vaults

Both designs can use serious cryptography. They differ in where the encrypted blob lives, who can lock you out of it, and how many strangers share your target.

**A hosted commercial manager.**

- Setup is short. A new phone signs in and the vault appears.
- The vendor's servers hold every customer's ciphertext. That server is a honey pot. LastPass, 2022: attackers copied backups of customer vaults from cloud storage. Password fields were encrypted with a key derived from each person's master password, which LastPass did not have. Website URLs were not encrypted. Account metadata (names, emails, phone numbers, billing addresses, source IP addresses) was copied too. In a later update LastPass said the copied MFA database included authenticator seeds, and that the key for that database was among the secrets taken in the same incident. Encryption held for people whose master password was actually strong and whose KDF was not a short PBKDF2. Everyone else inherited an offline cracking problem and a map of which banks to phish. You also inherit the vendor's disclosure timing.
- If support can reset your account, an attacker who gets through support can reset it. If nobody can reset it, you need the paper kit. Pick one, and notice that you picked it.
- A banned account, a billing failure, or a policy decision can remove the only copy. Keep your own encrypted export anyway.

**Browser password sync (iCloud Keychain, Google Password Manager, and the others).**

- It is already on the phone, and it is where many passkeys live. Reasonable for Tier 2. A bad place to keep a whole life if that single Apple or Google account is the root of trust and you have not hardened it.
- You usually cannot set the KDF yourself, and you usually cannot drop one encrypted file in a safe without also trusting the platform account.

**Offline-first, with sync you choose.**

- The app encrypts a file before any network sees it. Claviger's local file is a `.claviger` envelope: random salt, Argon2id at the default above, AES-256-GCM, optional `.clavigerkey`. There is no Claviger account to stuff, ban, or phish. The passphrase does not leave the device.
- Sync is a file copy: iCloud Drive, Syncthing, a USB stick, a NAS. The sync provider sees an opaque blob, the filename, and the times you edit it. They do not get an index of bank URLs from the file format. Use a dull filename so the name itself is not the index.
- There is no central pile of every user's vault. An attacker who wants yours has to take your file. That is a smaller target than a vendor database. It is still a real target if the account that holds the sync folder is weak. The Apple ID on that folder is Tier 0 for that reason.
- Lockout is local. Nobody emails you a reset. The paper kit and the second copy are the reset. That is the trade, on purpose.
- Malware on an unlocked machine still wins. Offline-first removes the shared server from the blast radius. It does not make a compromised laptop safe.

**A server you run (Vaultwarden).**

- Middle path. Clients still encrypt before upload. You get multi-device sync without putting the vault in a password-manager company's customer database. Claviger talks to stock Vaultwarden for this, including passkeys, and it also opens a local `.claviger` file when you do not want a server.
- You accept the chores: updates, TLS, and backups of the server. A bug, or a stolen disk, reveals ciphertext and metadata (account email, and sometimes URL fields, depending on the server and its settings). The master password still has to be guessed.
- Do this if you already keep a small service patched and backed up. An unpatched VPS with a weak admin password is worse than a file on your disk.

**Choose on purpose.**

- One person, a few devices, willing to keep a paper kit: a local encrypted file, plus a sync folder or a USB copy you have actually opened.
- A family that needs shared items and timed emergency access, and that will not run a server: a hosted manager with a unique long passphrase, the slowest KDF they offer, a passkey on that account, and an encrypted export in the 3-2-1 kit. Read their breach history first.
- You already run services and test backups: Vaultwarden on a host you patch, clients that encrypt locally, server backups that are encrypted and restored on a schedule.
- Skip the non-choice: the same passwords in Chrome, in a manager, and in a spreadsheet. That is three vaults and no strategy.

## 8. Fifteen-minute migration

Do this today. Do not wait for a free afternoon. Fifteen minutes moves the crown jewels. The long tail can wait for the next short block.

The timer is a commitment, not a speedrun. If a site's 2FA enrollment runs long, finish the password change, save the recovery codes, and move on. Never leave a changed password that the vault does not hold.

**Minutes 0 to 2. Create the vault.**

- Install the manager. On a Mac that is Claviger, use the notarized disk image or `brew install --cask xiaolai/tap/claviger`. Any manager that generates random passwords and binds them to domains is enough to start.
- Create the vault with a six-word Diceware passphrase you just rolled, not a password you have used. Write the six words on paper before you confirm, so a typo does not lock an empty vault.
- Lock it and unlock it once from memory.
- Turn on the OS credential provider (AutoFill). Leave the browser's built-in saver on for a few more minutes, only so you can see what it already stored.

**Minutes 2 to 5. Write the Tier 0 list, on the same paper.**

1. Primary email
2. The Apple, Google, or Microsoft account that owns this phone and your backups
3. The other of those, if a second one can reset the first
4. Bank
5. Registrar, or whatever account can reset your email
6. Carrier, if you can sign in and set a port freeze

If you only finish these, the session worked.

**Minutes 5 to 12. Replace each Tier 0 password. Email first.**

Email goes first because it receives the other resets.

1. Open the real site from a bookmark you trust or by typing the address you already know. Do not use a search ad.
2. Sign in with the old password.
3. Generate a new random password in the manager, 20 characters or more. Save the item with the correct `https://` URL before you submit. A failed save must not leave you holding a password nobody stored.
4. Submit the change. Confirm sign-in in a private window with AutoFill, not with muscle memory.
5. Turn on the best second factor the site offers: passkey, then hardware key, then TOTP. Put recovery codes in the item notes and on the paper.
6. If a stronger factor works, remove SMS.

If the site rejects the generated password for length, use the longest random string it allows and note the limit on the item. If you run out of minutes after email, the device account, and the bank, stop. Schedule the rest for tonight. Do not skip email to "get through the list."

**Minutes 12 to 14. Close the old doors.**

- Turn off password saving in every browser you use. Leave the manager's AutoFill on.
- In the primary mailbox, look for forwarding rules and unfamiliar filters. Attackers hide a forward.
- Set the carrier PIN or port freeze if you reached that account.
- Sign out sessions you do not recognize on the Apple or Google account. Write down anything odd and return tonight. Do not spend the whole window in the session list.

**Minutes 14 to 15. One backup, then stop.**

- Copy the encrypted vault to a second place (USB, another disk, or a sync folder a second device has opened).
- Put the paper passphrase and the Tier 0 codes in the envelope.
- Stop. Tier 1 is the next 15-minute block: GitHub, Amazon, work single sign-on, medical. Tier 2 happens at the next login. Generate, save, move on. Do not invent a temporary pattern "for now."

**This week, not in the 15 minutes.**

- Finish Tier 1.
- Run the old, retired passwords through a breach check. A retired password that is still live on a forgotten site is not retired. Have I Been Pwned does this for account emails. Claviger's Watchtower stays on the device unless you explicitly run the online check, which sends only the first five characters of a SHA-1 hash to the range API, not the password.
- Delete plaintext exports from the migration. Empty the trash. An import file left in Downloads is how a careful migration still leaks.
- Put a ten-minute restore test on the calendar for seven days from now.

**If one password is on everything.** Change email, then the bank, then the password manager, in that order, today. The other copies of that password are mop-up. The accounts that can reset other accounts are the emergency.

## Sources

- NIST, SP 800-63B-4, password authenticators and verifiers (August 2025): <https://pages.nist.gov/800-63-4/sp800-63b/authenticators/>
- EFF long wordlist for dice-generated passphrases: <https://www.eff.org/dice>
- LastPass, security incident update (1 March 2023): <https://blog.lastpass.com/posts/security-incident-update-recommended-actions>
- Have I Been Pwned: <https://haveibeenpwned.com>

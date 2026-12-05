# Using P2P Messenger

## Start

```sh
cargo run --locked -p p2p-desktop --features native
```

Create a local profile with a name and password. There is no phone-number signup,
account server, or password-reset service. The password protects this device's
encrypted vault. Automatic deletion and duress passwords are optional advanced
settings; they are not required to chat.

The app locks after five minutes without input. Locking disconnects the network
and clears displayed messages, drafts, verification forms, and passwords.
**Message text is currently session-only.** MLS state, queued encrypted messages,
verified contacts, profile name, and applied network settings survive restart.
This is not a permanent message-history application.

## Add a contact and start chatting

1. Both people open **Contacts → Copy my contact link** and exchange links using
   a channel they already trust.
2. Paste the other person's link and select **Add contact**.
3. Select the contact and open **Verify contact**.
4. Each person creates a verification request. Exchange requests, paste the
   other's request under step 2, and send back the generated response.
5. Paste the response to your own request under step 3. Select **Check response**.
   Compare the displayed code with the code your friend reads over a trusted
   voice call or in person. Enter that code and confirm. Both people must
   complete their own request.
6. In **Profile**, copy your connection address. With the default Tor route,
   initialization/publication may take several minutes.
7. Paste your friend's address in their contact details, select **Connect**,
   then **Open chat** after the connection is established.

An imported link alone does not verify a person. A changed or compromised contact
requires an explicit trust reset and a fresh verification exchange.

## Chat

- **New chat** opens Contacts. Select an existing conversation in the chat list.
- **Enter** sends; **Shift+Enter** inserts a new line.
- Drafts stay associated with their conversation and channel until you lock.
- “Sent” is transport progress; “Delivered” requires an authenticated receipt.
- Offline ciphertext can be queued within the backend's limits. Both devices
  eventually need to connect: there is no central offline-delivery server.
- **Chat details** contains channel selection and administrator group actions.
  Adding a member requires a verified, connected contact.

## Files

Choose **Attach file** in a chat, or open its **Files** view. Received files remain
encrypted in quarantine until the release policy permits saving.

To enable scanning, install and configure ClamAV's `clamd` locally, with current
signatures and an INSTREAM listener on **127.0.0.1:3310**. Keep that listener
loopback-only and configure the daemon not to retain samples. Enable **Use local
ClamAV** in Settings and apply settings. This app neither installs ClamAV nor
downloads its signature database.

Select **Scan file**, then **Save file…**. Scanning runs on a worker thread with a
bounded deadline. Saving requires all of:

- completed transfer integrity verification;
- an explicit no-threat result from the local scanner;
- successful format validation and a TXT, PNG, or GIF extension;
- explicit user approval through Save.

Unavailable, failed, malformed, or threat-positive scanner responses deny release.
A clean scan is not a guarantee that a file is harmless. Saving creates plaintext
outside the vault, never launches the file, and never overwrites an existing path.
If saving fails, retry with a new filename or discard the unsaved in-memory copy.

## Privacy settings

Fresh profiles use embedded Tor without direct fallback. Direct networking is an
explicit opt-in and exposes your IP address. An external SOCKS5 proxy is not
automatically verified as Tor. The selected route is saved inside the encrypted
vault; invalid saved routing settings block startup.

Applying settings restarts connections and clears session-only message text and
active transfers. A persistent onion identity can be correlated across sessions.
Scheduled onion rotation is not implemented and is rejected rather than silently
using a persistent identity.

See [release readiness](RELEASE_READINESS.md) before considering distribution.

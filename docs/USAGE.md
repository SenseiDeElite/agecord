# Usage Guide

This guide covers every screen and action available in the extension popup, plus how encryption behaves in Discord.

## First Time Setup

1. Click the extension icon in your toolbar. On first run you will see the **Create your keypair** screen.
2. Choose a passphrase and type it into **Passphrase**, then repeat it in **Confirm passphrase**. A new passphrase must:
   - be **16 to 128 characters** long,
   - include an uppercase letter (A–Z), a lowercase letter (a–z), a number (0–9), and a special character (`!@#$%^&*`).

   The strength bar under the fields gives live feedback. The same rules apply every time you set a new passphrase: during setup, when importing a keypair, when choosing an export passphrase, and when changing your passphrase.
3. Click **Generate keypair** to create and locally store your keys. Keep the window open until it finishes.
4. Open **My public key** and click **Copy** to share your public key with a contact.

If you already have a keypair from an earlier export, click **Import existing keypair** instead. See [Importing an Existing Keypair](#importing-an-existing-keypair).

## Unlocking the Extension

If the extension is locked, you will see the **Unlock Agecord** screen.

1. Enter your current passphrase in the **Passphrase** field.
2. Click **Unlock** to decrypt your local keypair and contacts for the session.

After **3 consecutive wrong passphrases**, unlocking is disabled for **10 minutes** and a countdown is shown. The lockout survives closing the popup.

If you do not remember your passphrase and want to start fresh, click **Set up new keypair**. This opens the **Erase everything?** confirmation dialog:

- This permanently deletes your keypair and all contacts.
- Encrypted messages become unreadable forever unless you have a backup.
- Only proceed if you have forgotten your passphrase.
- Type `CONFIRM` in the text field, then click **Erase**. Click **Cancel** to back out instead.

## Importing an Existing Keypair

On the **Create your keypair** screen, click **Import existing keypair**.

1. Paste your **Encrypted private key blob** (see [Export private key](#advanced-options)).
2. Enter the **Export passphrase** that was used when the blob was created.
3. Choose a **New passphrase** for this device and repeat it in **Confirm new passphrase**. It must meet the [passphrase rules](#first-time-setup).
4. Click **Import & unlock**. Keep the window open until it finishes.

## Main Popup

Once unlocked, the main popup shows:

- A **Lock session** button (lock icon) at the top left, which locks the extension until you enter your passphrase again.
- **My public key** (key icon) and **About** (info icon) buttons at the top right.
- An **Encryption** switch, which turns the extension's message encryption and decryption on or off. Beneath it, a status line reads **Armed for N recipients** when on, or **Paused. Messages send as plain text.** when off.
- A **Search** field to filter your list by name.
- A **Contacts** list with **Export contacts** and **Import contacts** icons. Each entry shows its name and a subtitle: **Direct message**, **Group** with its member count, or **Server** with its member count.
- An **Add** button at the bottom to add a new recipient.

## My Public Key Page

Open this page from the key icon in the main popup.

- **Public key** box displays your full public key, with a **Copy** button to copy it to your clipboard for sharing with contacts.
- **SHAKE256 fingerprint** shows a 64-byte fingerprint of your public key, broken into groups for easy comparison. Verify a contact's key out-of-band by comparing fingerprints directly with them.

### Advanced Options

Below the fingerprint, an **Advanced** section provides:

**Change passphrase**
1. Click **Change passphrase**.
2. Enter your **Current passphrase**.
3. Enter a **New passphrase** and repeat it in **Confirm new passphrase**. It must meet the [passphrase rules](#first-time-setup) and differ from your current one.
4. Click **Change passphrase**. Your data is re-encrypted with the new passphrase and you are asked to unlock again. Click **Cancel** to back out.

**Export private key**
1. Click **Export private key** to open the **Export key** sheet.
2. Enter your **Unlock passphrase**.
3. Enter a separate **Export passphrase** and repeat it in **Confirm export passphrase**. It must meet the [passphrase rules](#first-time-setup). The exported blob is encrypted with Argon2id and XChaCha20-Poly1305 using this export passphrase.
4. Click **Encrypt & show** to reveal the **Encrypted key blob**, or **Cancel** to back out.
5. Click **Copy & close** to copy the blob, or **Close** / **Done** to dismiss it.
6. Store both the encrypted blob and the export passphrase in a trusted password manager. Anyone with both can fully restore your keypair.

**Regenerate keypair**
1. Click **Regenerate keypair**.
2. A confirmation dialog warns that this creates a new keypair, all previous encrypted messages become unreadable, and contacts are disabled.
3. Type `CONFIRM` and click **Regenerate** to proceed, or **Cancel** to back out.

**Clear storage**
1. Click **Clear storage**.
2. The **Clear all data?** dialog warns that this permanently deletes your keypair and all contacts, and that encrypted messages become unreadable without a backup.
3. Type `CONFIRM` and click **Erase** to proceed, or **Cancel** to back out.

## Adding a Recipient

Click **Add** from the main popup to open the **New entry** screen. Choose a type with the **Contact**, **Group**, or **Server** selector at the top. Click **Save** in the top right when done. IDs must be numeric.

You can store up to 1,000 contacts and 200 servers.

### Adding a Contact

1. Set the type to **Contact**.
2. Paste the numerical **Channel ID** of your direct message (found in the Discord URL as `discord.com/channels/@me/CHANNEL_ID`).
3. Enter a **Name** for the contact.
4. Paste their **Public key** (it looks like `age1pq1...;mldsa87:...`).
5. Click **Save**.

Each contact must have a unique name and public key.

### Adding a Group

1. Set the type to **Group**.
2. Paste the **Channel ID** of the group chat (found in the Discord URL as `discord.com/channels/@me/CHANNEL_ID`).
3. Enter a **Name** for the group.
4. Under **Members**, click **Select members**. Use the search field to find existing contacts, then check each contact who should be able to read encrypted messages in that group. A group can have up to 10 members.
5. Click **Done**, then **Save**.

### Adding a Server

1. Set the type to **Server**.
2. Paste the **Server ID** (found in the Discord URL as `discord.com/channels/SERVER_ID/CHANNEL_ID`).
3. Enter a **Name** for the server.
4. Under **Members**, click **Select members**. Use the search field to find existing contacts, then check each contact who should be able to read encrypted messages in that server.
5. Click **Done**, then **Save**.

A server entry applies to every channel in that server. A group or server needs at least one member before it will encrypt anything.

All sides need to have added each other before encrypted messaging works correctly.

## Importing and Exporting Contacts

**Import**
1. Click the **Import contacts** icon (upload arrow) in the main popup's Contacts section. This opens an **Import contacts** page in a new tab.
2. Click **Choose file** and select your Agecord contacts JSON export file.
3. When the import finishes, a dialog reports **Import complete** or **Import failed**. Click **Done**; the extra tab closes.

Only version 2 exports are accepted. Entries that are invalid, duplicated within the file, or already present in your list are skipped, as are groups and servers whose members cannot be matched to your contacts and anything past the contact or server limits. Your existing entries are never overwritten.

**Export**

Click the **Export contacts** icon (download arrow) to save your current contacts to `agecord_YYYY-MM-DD.json`.

## Managing an Existing Entry

Click an entry in the main popup list to open its detail card.

**Contacts** show the name, **Direct message**, and the contact's **SHAKE256 fingerprint**. **Groups** and **servers** show their name, member count, and the **Channel ID** or **Server ID**.

Every card has:

- An **Encrypt to this contact** toggle (**Encrypt in this group** or **Encrypt in this server** for those types), to enable or disable encryption for that specific recipient without turning off global encryption.
- **Edit contact** (or **Edit group** / **Edit server**). The edit screen lets you update the ID, name, and, for contacts, the **Public key**; for groups and servers you can also change the members. Click **Save** to keep your changes.
- **Delete contact** (or **Delete group** / **Delete server**), which opens a **Delete recipient?** confirmation. Click **Delete** to confirm, or **Cancel** to back out. Deleting removes the entry permanently.
- A close button to return to the main popup without making changes.

## Sending Messages

1. Make sure the **Encryption** switch is on, the extension is unlocked, and the recipient, group, or server has been added with its toggle enabled.
2. Type your message in Discord as normal and press **Enter**. The extension intercepts the key press, encrypts and signs the message, and attaches it to your Discord message as an `.age` file. The text box is cleared.
3. Press **Enter** again to confirm sending, as Discord would for any attachment.

Encrypted messages are sent as `.age` file attachments in Discord.

- Messages longer than 4,000 characters are sent in full as an encrypted file attachment instead of being cut short.
- Files you attach to a message in an encrypted channel are encrypted too, up to just under 1 GiB per file.

If encryption is off, the extension is locked, or the channel has no enabled entry with recipients, messages are sent as normal **plain text**. Check the status line under the **Encryption** switch if you are unsure.

### Forum posts and new threads are not encrypted

A forum post or a new thread does not have a channel yet, so there is nothing to bind an encrypted message to. While you are creating one, Agecord leaves Discord alone: the text and any files you add to the **Create Post** or **Create Thread** panel are sent **unencrypted**. Once the post or thread exists, messages you send inside it are encrypted as usual.

## Receiving Messages

Received encrypted messages are automatically decrypted and shown inline in Discord with a lock badge, provided the sender has been added as a contact with a matching public key. While the extension is locked or the **Encryption** switch is off, encrypted messages are shown as placeholders instead.

## Toggling Encryption

Use the **Encryption** switch at the top of the main popup to enable or disable the extension's encryption and decryption globally without affecting your stored keys or contacts.

## About Page

Open the About page from the info icon in the main popup. It displays:

- The extension name and current version.
- A **Source code** link to the GitHub repository.
- The **GNU GPL v3.0** license.
- A **Third-party notices** link, covering third-party attributions.
- A reminder that Agecord is not affiliated with Discord Inc. and is a research project to be used at your own risk.

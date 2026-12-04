# Quest

Quest is an end-to-end encrypted messaging app with a phishing warning system and an administrator console. Send a direct message, create a group, or share a file. Quest scans incoming chat text and links on the recipient’s device and hides suspicious messages behind a review prompt.

## Chat preview

![Quest conversation in Chrome showing incoming and outgoing messages, an attachment, and a suspicious-message warning](docs/screenshots/quest-chat.png)

The chat header shows the conversation name and your connection status. Incoming messages sit on the left and your messages sit on the right. Use the paperclip to attach a file, or type a message and press **Enter** or **Send**. An amber card marks a suspicious message. Select **Review** to choose whether to keep it hidden or reveal it for the current visit.

<details>
<summary>See the chat at a narrow browser width</summary>

![Quest chat at mobile width with an attachment, warning card, and compact composer](docs/screenshots/quest-chat-narrow.png)

</details>

## What’s included

| Component | Source | Local address |
| --- | --- | --- |
| Messaging client | [`quest_app_source/`](quest_app_source/) · Flutter | `http://localhost:8080/chat/` |
| Backend | [`quest_backend_source/`](quest_backend_source/) · Node.js, Fastify, PostgreSQL | `http://localhost:8080/health` |
| Admin console | [`quest_admin_source/`](quest_admin_source/) · React, Vite | `http://localhost:5173/` |

- **Messaging.** Direct and group conversations, encrypted attachments, and local conversation history. The client runs in Chrome or as a macOS app.
- **Phishing detection.** Incoming text and links are checked on the device. Link reports can include the suspicious URL. Text reports include a fixed category and detection metadata. The original message text stays in chat.
- **Admin review.** The console shows report totals, timestamps, risk scores, and seven phishing categories. Administrators can classify reports, manage the domain allowlist, and review the audit log.
- **Authority exports.** Administrators can download CSV and JSON reports. Quest records exports in the audit log and prepares files for handoff through the authority’s approved channel.

## Run locally

Install Flutter, Node.js, and PostgreSQL. The browser client runs in Chrome. The optional macOS build also uses Xcode. Follow [the local setup guide](TESTING.md) to configure PostgreSQL, set your backend `.env`, apply the schema, and create a test administrator.

Once the database and `.env` are ready, build the browser client from the repository root:

```bash
cd quest_app_source
flutter pub get
flutter build web --base-href /chat/ --no-web-resources-cdn --no-wasm-dry-run
```

Open a terminal in `quest_backend_source` and run:

```bash
npm install
npm run migrate
npm run build
npm start
```

Open another terminal in `quest_admin_source` and run:

```bash
npm install
npm run build
npm run preview
```

Open the [messaging client](http://localhost:8080/chat/) or the [admin console](http://localhost:5173/). If Flutter isn’t on your path, use the absolute path to your Flutter executable in the build commands.

## Test the chat with two browser tabs

1. Open [Alice’s tab](http://localhost:8080/chat/?profile=alice) and [Bob’s tab](http://localhost:8080/chat/?profile=bob) in Chrome. Each profile keeps separate session and encryption keys.
2. Use the existing test accounts, or create `quest_test_alice` and `quest_test_bob` with the sample passwords in [the testing guide](TESTING.md#4-create-the-messaging-accounts).
3. In Alice’s tab, choose **New chat**, enter `quest_test_bob`, and send `Hello Bob, this is Alice.` Bob should receive it and be able to reply.
4. Attach a small text file. In Bob’s chat, select **Download** and check that the downloaded contents match the source file.
5. Send the reserved test address `http://192.0.2.45/login` as a message. Bob should see the amber warning. Test **Review → Don’t Open**, then open **Review** again and choose **Open Anyway**. Return to the chat list and reopen the conversation to check that the message is hidden again.
6. Resize the browser window and check that the chat, file controls, and composer remain usable.

See [TESTING.md](TESTING.md) for group chat, phishing classification, dashboard checks, report exports, and automated test commands. The screenshots use disposable demo accounts and messages.

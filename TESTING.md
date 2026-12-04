# Test Quest on your Mac

Quest has two browser screens. Messaging is at [localhost:8080/chat/](http://localhost:8080/chat/) and the admin console is at [localhost:5173](http://localhost:5173/). Use Chrome for the steps below. Keep the terminal windows that run the two servers open.

## 1. Check PostgreSQL and the backend settings

You previously created the `quest` database and the `questuser` PostgreSQL role. Start the service if needed and check the connection by TCP.

```bash
brew services start postgresql@19
pg_isready -h 127.0.0.1 -p 5432
cd /Users/macbook/Downloads/quest/quest_backend_source
```

Expected output includes `accepting connections`. Keep your existing `.env`. Check that `PORT=8080` and that `DATABASE_URL` points to `quest` with the password you set for `questuser`. Keep your two existing, different JWT secrets. To check the database login directly, enter the PostgreSQL password at the prompt.

```bash
psql -h 127.0.0.1 -U questuser -d quest -c 'SELECT current_database();'
```

## 2. Build the messaging website and start the backend

If an earlier backend command is still running, press **Control+C** in its terminal before starting the new one. The backend discovers the web build at startup.

```bash
cd /Users/macbook/Downloads/quest/quest_app_source
/Users/macbook/Downloads/flutter/bin/flutter pub get
/Users/macbook/Downloads/flutter/bin/flutter build web --base-href /chat/ --no-web-resources-cdn --no-wasm-dry-run

cd /Users/macbook/Downloads/quest/quest_backend_source
npm install
npm run migrate
npm run seed:admin -- quest_test_admin 'QuestAdmin-Test2026!'
npm run build
npm start
```

The seed command creates or updates the named **test** administrator. Use a different name and a private password for any real administrator. In a separate terminal, run `curl -fsS http://localhost:8080/health`. Expect `{"ok":true}`. A `503` means the backend could not connect to the database or the schema still needs to be applied.

## 3. Build and start the admin console

If your previous Vite server is still using port 5173, stop it with **Control+C** in its terminal. In a separate terminal, run these commands.

```bash
cd /Users/macbook/Downloads/quest/quest_admin_source
npm install
npm run build
npm run preview
```

Open [localhost:5173](http://localhost:5173/). Replace the prefilled username with `quest_test_admin`. Enter `QuestAdmin-Test2026!` and click **Sign in**. You should see **Phishing overview**, four totals, and seven attack categories. A database with existing reports can start with nonzero counts.

## 4. Create the messaging accounts

Open three Chrome tabs with these exact addresses. Each `profile` keeps its own browser login and encryption keys. You can complete the direct chat test with just Alice and Bob. Charlie is for group membership testing.

| Browser tab | Username | Password |
| --- | --- | --- |
| [Alice](http://localhost:8080/chat/?profile=alice) | `quest_test_alice` | `QuestAlice-Test2026!` |
| [Bob](http://localhost:8080/chat/?profile=bob) | `quest_test_bob` | `QuestBob-Test2026!` |
| [Charlie](http://localhost:8080/chat/?profile=charlie) | `quest_test_charlie` | `QuestCharlie-Test2026!` |

For each new account, click **Create account** at the bottom of **Welcome back**. Leave **Backend server address** set to `http://localhost:8080`. Enter the username and password from the table. Enter the same password in **Confirm password**, then click the large **Create account** button. When the app opens your chat list, the dot at the top turns green when it connects.

If you already created that account with this test password, use **Sign in** at the bottom of the creation screen. If the name is already in use and you do not know the password, choose a unique name such as `quest_test_alice2` and use that name in the following steps. The local profile in the page header tells you which tab you are using. The username belongs in the account form.

To check validation, try different confirmation text before creating an account. You should see **The passwords do not match**. Correct it and submit. To test an incorrect password, sign out once and try a wrong password on the sign-in page. Then sign in with the correct password.

## 5. Test encrypted messages, files, and groups

1. In Alice’s tab, hover over the top-right icons to find **New chat**. Click it, enter `quest_test_bob`, and click **OK**. Send `See you at the library at five.` with Enter or the send icon.
2. In Bob’s tab, click **Refresh** if needed, then open the chat with Alice. Bob should see the message without a warning. Reply `Thanks, see you there.` and confirm Alice receives it.
3. In the same chat, use Alice’s paperclip icon to attach a small text file. In Bob’s tab, click **Download** and open the saved file from Chrome’s downloads. Check that its contents match the original. Quest does not scan file contents for malware.
4. Go back to Alice’s chat list. Click **New group**, enter `Quest test room` as the group name, enter `quest_test_bob` in the usernames field, and click **Create**. Open **Members** in the group, choose **Add member**, and enter `quest_test_charlie`.
5. In the group, send `Group hello from Quest.` Bob and Charlie should both be able to open the group and read it. As Alice, open **Members** and remove Charlie using the icon next to his username. Send `Group hello after removal.` Bob should receive it and Charlie should lose access to the group.
6. Reload Bob’s browser tab. Expect Quest to restore the login and show the existing conversation history in the same browser profile. Test **Log out**, then sign back in with Bob’s test credentials.

## 6. Test phishing warnings and dashboard data

1. Open the direct chat between Alice and Bob again. From Alice, send `http://192.0.2.45/login` as a message. The address uses a reserved test IP. Keep it in the chat field.
2. In Bob’s chat, wait for **Suspicious message**. Click **Review**, then **Don’t Open**, and confirm the message stays hidden. Click **Review** again, then **Open Anyway**. The message text should appear. Open the chat again and verify the message is hidden again. An override is recorded in the admin console.
3. From Alice, send `Please share your OTP to verify your account`. Bob should get another warning. This event reports the fixed `OTP_SCAM` category.
4. In the admin console, open **Overview** and click the refresh icon. Look for the test URL in **Recent phishing reports** with Bob as the affected account. The link adds one **Website Phishing** report. The text warning adds an **Unclassified** report until it is reviewed. The timestamp and risk score should be present on both.
5. Open **Security events**, filter by `quest_test_bob`, and open the **Flagged text** row. Use **Reviewed phishing classification** to select a category such as **Vishing (Voice Phishing)** for this synthetic test. Click **Save classification**. Return to **Overview**. The selected category should increase by one, the unclassified count should decrease by one, and the total report count should stay the same.
6. To see each category update, repeat step 5 with Email Phishing, Spear Phishing, Whaling, Clone Phishing, Smishing, and Vishing. Each reclassification moves that same report. In a real review, choose the attack type supported by the evidence. Quest automatically labels flagged links as Website Phishing. It does not infer which external channel a copied message came from.
7. In **Security events**, choose **Opened anyway** to find the override and open it to see its activity trail. To test the allowlist, open **Allowlist**, add `quest-test.example` with reason `Temporary test entry`, then remove it. Confirm the add, removal, and classification appear under **Audit log**.

For the anomaly checks, sign out of a disposable messaging account and enter an incorrect password five times within ten minutes. Look under **Security events → Login anomaly** for **Repeated failed logins**. To test a new device, sign into that account in a fresh Chrome profile. A **New device** event should appear. To test transfer volume in an unused test account, send three harmless files of 6 MiB each within an hour and look under **Transfer anomaly** for **Volume spike**. Existing transfer history can affect this threshold.

## 7. Test authority report export

1. In **Overview**, click **Export authority report** for CSV and **JSON** for the detailed JSON. Look in your browser downloads for files named `quest-phishing-report-...`.
2. Open the files and find your test URL. Check the timestamp, event ID, attack type, account, detector version, and risk score. The JSON also contains the aggregate counts and report generation time. The report includes the text warning’s category. The original OTP test sentence stays in the chat history of the participating clients.
3. Return to **Audit log** and look for **Phishing report exported**. Sign out of the administrator account and confirm you return to the admin sign-in screen.
4. For an actual case, use the verified authority’s approved secure intake method to send the exported file. The project downloads the file to your device. It has no configured government submission endpoint. Use only synthetic data for this walkthrough.

## 8. Optional macOS app and automated checks

Browser testing does not require opening the desktop app. To check the macOS app, keep the backend running and start the native client from a new terminal.

```bash
cd /Users/macbook/Downloads/quest/quest_app_source
QUEST_PROFILE=desktop /Users/macbook/Downloads/flutter/bin/flutter run -d macos
```

The desktop app uses the same account database. Sign in with one of the messaging accounts you created. It has its own device keys and may produce a **Login anomaly** for the new device. The Chrome and desktop apps each keep their own local decrypted message history. Browser storage for the site is cleared when you delete site data, and private windows remove their storage when the private session ends.

```bash
cd /Users/macbook/Downloads/quest/quest_app_source
/Users/macbook/Downloads/flutter/bin/flutter analyze
/Users/macbook/Downloads/flutter/bin/flutter test
```

Run the backend integration suite against a disposable, migrated database with a seeded administrator. Set `DATABASE_URL` to that database before running `npm test` in `quest_backend_source`. The native integration test also creates a test account. Point it to a backend running on a disposable database and use a fresh local profile.

```bash
cd /Users/macbook/Downloads/quest/quest_app_source
/Users/macbook/Downloads/flutter/bin/flutter test integration_test/macos_auth_test.dart -d macos \
  --dart-define=QUEST_PROFILE=macos_test_run \
  --dart-define=QUEST_TEST_SERVER=http://127.0.0.1:18080
```

If the browser shows an old page after a rebuild, hard refresh with **Command+Shift+R**. For a blank dashboard or connection error, check `/health` first, then verify both terminal servers are running. Browser link scanning treats a shortened URL that it cannot resolve as suspicious. The browser does not follow cross-origin redirects for the scanner.

# Notifications

The firewall can tell you by email, on your phone or in a chat when something happens. This takes two
steps: a **channel** says where messages go, and a **rule** says what to tell and when.

## Add a channel

=== "Web interface"

    **Alerts and automation › Notifications**: **Add notification channel**. **Send test** in the list tries it, also before
    the commit.

    ![A channel for a phone](images/gui/notifications/notifications+phone.png)

=== "Command line"

    A channel is called `alert` there. This one sends to the free app [ntfy](https://ntfy.sh). Replace
    the last part of the address by a long random word, because whoever knows it can read along:

    ```
    fw# set alert phone type ntfy url https://ntfy.sh/fw-k3v9x2mq7t rules-only
    fw# commit
    fw# exit
    fw> test alert phone
    ```

A channel gets every event by itself. `event` limits it to some, and `rules-only` to what rules send.
Messages wait while the internet connection is down, for up to a day. Several events at once
become one message on a phone or in a chat.

| Type | Needs | Good to know |
| --- | --- | --- |
| `email` | A mail server and usually a password | For a personal Gmail account, `smtp.gmail.com:587` and an app password |
| `microsoft365` | An application in Entra ID | See [below](#email-with-microsoft-365) |
| `google` | A service account of Google Workspace | See [below](#email-with-google-workspace) |
| `ntfy` | The free app | The text passes through a public server, unless you run your own |
| `telegram` | A bot, which `@BotFather` in Telegram makes | Write to your bot once, then **Detect chat ID** adds you |
| `pushover` | The app, which costs a few dollars once | |
| `whatsapp` | A business account at Meta | See [below](#whatsapp) |
| `sms` | An account with a number at Twilio | Each SMS costs money. Some countries require registration |
| `slack` | An app with an incoming webhook | |
| `teams` | A workflow in the channel that takes webhook requests | The older Office 365 connectors no longer work |
| `google-chat` | A webhook of the space | Needs Google Workspace |
| `discord` | A webhook of the channel | |
| `matrix` | The access token of a user in the room | |
| `gotify` | An application on your own server | |
| `pagerduty` | An integration of the type Events API v2 | The end of a problem closes its incident |
| `webhook` | Anything that takes JSON | Fields are `text`, `event`, `name`, `message`, `time`, `resolved`, `rule` and `importance` |

## Make rules

"If this happens, then tell these":

=== "Web interface"

    **Alerts and automation › Notifications**: **Add notification rule**. Choose events of the firewall, or write what to look
    for in the log. Below the search you see how many entries of the last day it finds.

    On the page **Log**, search until you see the right entries. **Create alert** makes a rule
    of the search.

    ![A rule about the log](images/gui/notifications/notifications+guests-try-ssh.png)

=== "Command line"

    ```
    fw# set notification-rule line event sdwan event link to phone importance high
    fw# set notification-rule guests-try-ssh log "action:blocked source:192.168.20.0/24 port:22" count 5 minutes 10 to phone text "A guest tries SSH"
    fw# commit
    fw# exit
    fw> show alerts
    ```

- **Events** are what the firewall itself notices, such as `link`, `commit` or `sign-in`.
- **Log** finds entries with the same words as [the search of the log](monitoring.md#search-the-log). Policies write there when
  their log setting is on. Attacks, threats, malware and requests that the web firewall stops are always there.
- `count` and `minutes` wait until something happens often, such as 5 times in 10 minutes.
- After a message about the log, a rule stays quiet for 10 minutes. The next message then tells how
  many entries there were. `quiet-minutes` changes that.
- `during` limits a rule or a channel to a [time range](time-ranges.md), such as working hours. What happens at other times is
  not sent later, but stays in the list of events.
- `importance` decides about the sound on a phone. Low makes none.

A rule looks at new entries only, and counts from zero after a restart.

## Email with Microsoft 365

Microsoft ends sending mail with a password (SMTP basic authentication) during 2027. The type
`microsoft365` uses its newer way:

1. In the [Entra admin center](https://entra.microsoft.com), under **App registrations**, register an application for this directory only.
2. Under **API permissions**, add the **application** permission `Mail.Send` of Microsoft Graph, and grant admin consent.
3. Under **Certificates & secrets**, make a client secret. It expires after the time you choose, so note the date.
4. Use the two IDs from the overview and the value of the secret:

=== "Web interface"

    **Alerts and automation › Notifications**: **Add notification channel**, and choose **Microsoft 365** under **Type**.

    ![A channel for Microsoft 365](images/gui/notifications/notifications+office.png)

=== "Command line"

    ```
    fw# set alert office type microsoft365 tenant 0f5e9a3c-1111-4222-8333-444455556666 account 7b1d2c3e-1111-4222-8333-444455556666 token "value-of-the-secret"
    fw# set alert office sender firewall@example.com recipient me@example.com
    ```

With this permission the application can send as everybody in the company. Limit it to the mailbox of
the sender with [RBAC for applications](https://learn.microsoft.com/en-us/exchange/permissions-exo/application-rbac) in Exchange Online.

## Email with Google Workspace

An app password with the type `email` is the quick way. Without passwords:

1. In the [Google Cloud console](https://console.cloud.google.com), turn on the Gmail API and make a service account with a key of the type JSON.
2. In the [Admin console](https://admin.google.com), under **Security › API controls › Domain-wide delegation**, add the client ID of the
   service account with the scope `https://www.googleapis.com/auth/gmail.send`.
3. Add a channel of the type `google`, paste the whole key file, and enter a mailbox of your domain as the sender.

Personal Google accounts have no delegation. Use the type `email` for them.

## WhatsApp

WhatsApp only accepts automatic messages from businesses, under conditions of Meta:

- You need a WhatsApp business account with a phone number that no app uses.
- Meta must approve the text first, as a template. That can take a day. Make one of the category
  Utility in English with one variable, such as `Message from the firewall: {{1}} End of message.`
- Meta charges for messages, and the people who get them must have agreed.

=== "Web interface"

    **Alerts and automation › Notifications**: **Add notification channel**, and choose **WhatsApp Business** under **Type**.

    ![A channel for WhatsApp](images/gui/notifications/notifications+mobile.png)

=== "Command line"

    ```
    fw# set alert mobile type whatsapp account 106540352242922 token "access-token" template firewall_message recipient +971501234567
    ```

`account` is the phone number ID that Meta shows, not the number. Use the permanent token of a system
user, because the first one Meta shows ends after a day. If this is only for yourself, Telegram or ntfy need none of that.

## Telegram

Make a bot with BotFather in Telegram, give the channel its token, and send the bot a message. Then the firewall finds the
chat to send to:

```
fw# set alert telegram type telegram token "123456789:AAF-the-token"
fw# exit
fw> find telegram-chats telegram
fw> configure
fw# set alert telegram recipient 123456789
```

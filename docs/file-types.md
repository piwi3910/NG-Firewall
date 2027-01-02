# File types

A file type is a named list of file extensions, such as `exe` and `msi`. You block it, or leave it out of a scan, by its name.
Change the list once, and it changes wherever it is used. Other firewalls call this file blocking profiles or file filters.

Where the firewall can read a file, it also looks at the beginning of its content. A program that somebody calls `photo.jpg`
is still a program.

| Where | What it does |
| --- | --- |
| [Policies](#block-them-in-a-policy) | Stops downloads of devices, for some zones, people, apps and times |
| [Proxy](proxy.md#filters) | Stops downloads of everybody who uses the proxy, also with FTP |
| [Reverse proxy](#protect-your-websites) | Keeps visitors from asking for such files, and from uploading them |
| [Malware scanning](malware-scanning.md#settings) | Passes files without a scan, such as video and disk images |

## Ready-made file types

These are there from the start. **Policies and objects › File types** shows them with their extensions, and so does the command line:

```
fw> show file-types
fw> show file-types macro
```

| Name | What is in it |
| --- | --- |
| `executables` | Programs and installers of all systems: `windows-programs`, `macos-programs`, `linux-programs`, `mobile-apps`, `java-programs` |
| `scripts` | `windows-scripts` and `unix-scripts`. JavaScript is not in it, because websites need it |
| `office-macros` | Office files with macros, such as `docm` and `xlsm` |
| `office-legacy` | Office files of the older formats, such as `doc` and `xls`, which can have macros too |
| `office-documents`, `pdf` | Documents without macros |
| `archives`, `disk-images` | Compressed files, and images of disks |
| `media` | `video`, `audio` and `images` |
| `torrents` | BitTorrent files |

Updates of the firewall can add extensions to them. You cannot edit them, but a file type of your own with the same name takes its place.

## Your own file types

=== "Web interface"

    **Policies and objects › File types**: **Add file type**. Enter extensions, choose other file types to include, or both.
    A list of file types elsewhere also has an entry to add one.

    ![A file type of your own](images/gui/file-types/file-types+risky-files.png)

    ![Your own file types and the ready-made ones](images/gui/file-types/file-types.png)

=== "Command line"

    ```
    fw# set file-type risky-files description "What nobody needs by download"
    fw# set file-type risky-files extension dwg extension tar.gz
    fw# set file-type risky-files member executables member office-macros
    fw# commit
    ```

Write extensions in small letters and without the dot. Capitals in the name of a file do not matter.

## Block them in a policy

=== "Web interface"

    1. **Policies and objects › Policies**: open the policy that lets these devices to the internet, and add the part **File blocking**.
    2. Choose the file types.
    3. For encrypted websites, which are nearly all, add the part **SSL inspection** with **Full SSL inspection**, and turn on [SSL inspection](decryption.md).

    ![The policy blocks file types](images/gui/file-types/policies+office-internet.png)

=== "Command line"

    ```
    fw# set decryption enabled
    fw# set policy office-internet from inside to outside action allow
    fw# set policy office-internet block-file-type executables block-file-type office-macros
    fw# set policy office-internet tls open
    fw# commit
    ```

The browser shows a page that says so, and the [log](monitoring.md) has an entry with the file, also when the policy does not log. To find them,
search for the extension, such as `filetype:exe`, or for all with `-filetype:none`.

Malware scanning does not have to be on for this.

## Protect your websites

<!-- pictures: set acme accept-terms -->

A [reverse proxy](published-services.md#headers-limits-and-cache) can refuse file types, for the whole website or for one route:

=== "Web interface"

    **Policies and objects › Reverse proxy**: open it, and choose **Blocked file types** on the tab **Access**.

    ![A website without such files](images/gui/file-types/reverse-proxy=shop--tab-access.png)

=== "Command line"

    ```
    fw# set certificate shop domain shop.example.com challenge http zone outside
    fw# set server-pool shop server web1 address 192.168.1.60 port 8080
    fw# set reverse-proxy shop pool shop host-name shop.example.com
    fw# set reverse-proxy shop limits block-file-type executables block-file-type scripts
    fw# set policy shop from outside service https action allow send-to reverse-proxy shop
    ```

Visitors who ask for such a file, by the path in the address, get status 403. Together with a [WAF profile](web-firewall.md) in block mode that
also holds for files that they upload, by name and by content.

## What it cannot do

- Encrypted connections that the firewall does not open show no files. Neither do SFTP, mail programs and messengers.
- Policies stop downloads. They do not stop uploads to the internet.
- What is inside an archive is not checked. Block `archives` if that matters, or let [malware scanning](malware-scanning.md) look.
- Many formats have no mark in their content, such as scripts without a first line that names a program. Those go by the name alone. So do
  parts of files that a program asks for, and answers with a compression that the firewall does not read.
- On your websites, the WAF looks at the first megabyte of an upload. The limits of a route only go by the address.
- A list goes by what a file is, not by what it does. Somebody who wants to can rename or pack a file so that it passes.

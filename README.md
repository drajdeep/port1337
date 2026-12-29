# Port 1337

A browser-only cyber security lab for PECCS691, with 10 practice rooms and 10 test rooms. Every target is simulated. Commands are read by a Python program that pretends to be Linux, Windows, Nmap or Metasploit, so they never run on your server and cannot reach any real computer.

> **Keep this repository private.** The room files contain the answers and the way each test room works. If students can open the repository, the exam is no longer an exam. Never upload the `.env` file: it holds the faculty password and the secret key.

## 1. Put it on GitHub

1. On GitHub choose **New repository**, name it `port1337`, select **Private**, and do not add a README.
2. Unzip `port1337.zip` on your computer, open a terminal inside the `port1337` folder, and run:

       git init -b main
       git add .
       git commit -m "Port 1337 lab"
       git remote add origin https://github.com/YOUR_NAME/port1337.git
       git push -u origin main

Upload the unzipped files, not the zip itself.

## 2. Let the VM read the private repository

On the VM, make a key that can only read this one repository:

    sudo apt update && sudo apt install -y git docker.io docker-compose-v2
    test -f ~/.ssh/id_ed25519 || ssh-keygen -t ed25519 -N "" -f ~/.ssh/id_ed25519
    cat ~/.ssh/id_ed25519.pub

Copy the line it prints. On GitHub open the repository, then **Settings > Deploy keys > Add deploy key**, paste it, and leave "Allow write access" off.

## 3. Install

### A new VM

    git clone git@github.com:YOUR_NAME/port1337.git ~/port1337-lab
    cd ~/port1337-lab
    sudo bash install.sh

It asks you to choose the faculty password, then prints the student address, the first class code and the faculty address.

### A VM that already runs an older copy

Accounts and progress live in a Docker volume, not in the folder, so the new copy picks them up. Copy the old `.env` too. Without its `SECRET_KEY`, every student's flags change.

    git clone git@github.com:YOUR_NAME/port1337.git ~/port1337-lab
    sudo cp ~/port1337/.env ~/port1337-lab/.env      # change the first path if the old folder is elsewhere
    cd ~/port1337-lab
    sudo FACULTY_PASSWORD='your password' bash install.sh

Everyone's running machines stop and must be started again, so do not update during a class. After this, use only the new folder.

Setting `FACULTY_PASSWORD` this way also changes the password at any later time. Keep the single quotes. The shell saves the line in its history, and `history -c` clears it.

### Open the port

Allow TCP 1337 in the Proxmox or provider firewall, or forward it from the router to the VM. Test it from a phone on mobile data. Keep SSH and the Proxmox page (8006) closed to the internet.

## 4. Turn on https

Over plain http, passwords cross the network unprotected. Caddy fixes this and gets a free certificate. It needs TCP ports **80 and 443** open to the internet. You do not need to buy a domain: `sslip.io` gives every IP address a name. For the address 203.0.113.7 the name is `203-0-113-7.sslip.io`.

1. Install Caddy with `sudo apt install -y caddy`.
2. Replace everything in `/etc/caddy/Caddyfile` with this, using your own name:

       203-0-113-7.sslip.io {
           reverse_proxy 127.0.0.1:1337
       }

3. In `.env`, change `HTTPS=0` to `HTTPS=1` and add two lines:

       BIND=127.0.0.1
       FORWARDED_ALLOW_IPS=*

   `BIND` closes port 1337 to the outside, so everyone must use https. The second line lets the lab see each visitor's real address, so one person's wrong passwords do not block the whole class. Never use it without `BIND=127.0.0.1`.
4. Run `sudo systemctl restart caddy && sudo docker compose up -d`, and open `https://203-0-113-7.sslip.io`.

If the page does not open, `sudo journalctl -u caddy -n 30` says why. The usual reason is that port 80 or 443 is closed. To go back, set `HTTPS=0`, delete the two lines and run `sudo docker compose up -d`.

## Rooms

| Practice room | Day | Test room | What is different in the test room |
|---|---|---|---|
| The Strongroom | 2 | The Sealed Tender | Find the altered file among four, crack a hash to open the encrypted file, pick the genuine letter from three |
| Alice, Bob and the Locked Drawer | 3 | Ward Records | A hospital with new files, a new policy and a billing website |
| Cargo Depot | 3 | The Print Room | A sudo rule instead of SUID, a password in a hidden backup, repairs made on the machine |
| DepotCart | 4 | FestPass | A discount field and a tier field, and students must find the requests themselves |
| Paperback Lane | 5 | Vinyl Vault | Five columns, a random table name, a five-digit blind value, SQL not shown |
| ShelfTalk | 6-7 | CampusVoice | A filter deletes script tags, so another payload is needed |
| Ice Station | 8 | The File Kiosk | A different service on an unusual port, so RPORT must be set |
| Blue Harbour | 9 | Twin Clinics | Two computers with only one weak, and an intruder's account to find |
| Kioptrix | 10 | Old Mooring | Samba is patched, and FTP is the weak service |
| The Incident | 11-12 | The Second Case | New evidence, a noisy log and a backup to choose |

Each test room is worth **100 points**. Test rooms give no commands and no hints, and a wrong answer does not explain what is wrong. Most answers are different for every student.

## Running an exam

Students in a practice class never see the test rooms, even when that class is set to "All practice rooms".

1. The first start makes a class called **Exam (all test rooms)** with its own code. It is switched **off**, so the code does not work yet.
2. Before the exam open `/faculty`, then **Classes**. Edit that class and tick only the rooms you want, or create a new class code for each exam.
3. When the exam starts, press **Turn on** and give out the code. Students use their usual email and password.
4. Press **Turn off** on the practice class during the exam. Otherwise students can switch back to it and read its instructions.
5. Watch the **Monitor** tab. At the end download the CSV, then press **Turn off** on the exam class. That stops everyone's work at once.

The lab does not limit attempts or end the exam by itself. Wrong answers are counted for each student in the dashboard and the CSV. The room minutes are only how long a machine runs before it must be started again, and students can extend them.

Try each test room yourself first, under a class code of your own.

## Accounts and class codes

- Students register once with name, roll number, stream, email and password, then log in with email, password and a class code.
- A class code decides which rooms appear. Progress and flags are separate for each class code.
- Passwords are stored as salted PBKDF2 hashes. Nobody can read them, but faculty can reset them.
- After 8 wrong passwords an account locks for 10 minutes. Registering needs a working class code.
- The faculty dashboard has three tabs. **Monitor** shows live progress, **Classes** manages codes and rooms, and **Accounts** resets passwords and edits or deletes students.

## Everyday jobs

Run these inside the folder on the VM.

    git pull && sudo bash install.sh              # update after you change the repository
    sudo docker compose logs --tail 50            # see messages
    sudo docker compose restart                   # restart
    sudo nano .env && sudo docker compose up -d   # change a setting
    sudo docker compose down                      # stop, progress is kept

Never add `-v` to the last command: it deletes every account and all progress.

Back up everything into the current folder:

    sudo docker compose stop && sudo docker cp port1337:/data ./backup-data && sudo docker compose start

The lab starts by itself when the VM restarts. Accounts and solved questions are kept, but running machines must be started again.

`CLASS_CODE` in `.env` only names the first class on the very first start. Change class codes in the dashboard.

## Adding or editing a room

Practice rooms are in `app/rooms` and test rooms in `app/rooms/exams`. List a new one in the `__init__.py` beside it, then run `sudo bash install.sh`.

The tests play every room from start to finish. They need `pip install httpx`, and they create and delete their own students, so use a spare copy of the lab rather than the live one:

    python tests/test_rooms.py http://127.0.0.1:1337 CLASS_CODE FACULTY_PASSWORD
    python tests/test_exams.py http://127.0.0.1:1337 CLASS_CODE FACULTY_PASSWORD

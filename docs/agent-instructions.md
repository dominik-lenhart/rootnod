# Agent instructions (P4-01)

A block to copy into the global instructions of coding agents (`AGENTS.md`, `CLAUDE.md`, Codex) on a host that runs rootnod. Host-specific secret names belong in the host's copy, not here.

```markdown
# Zugangsdaten nur über rootnod

Tokens, Passwörter und API-Keys liegen im rootnod-Vault, nicht in Dateien. Nie eine Token-Datei öffnen (`cat`, `source`, `grep`, Editor), nie einen Wert ausgeben, loggen, in eine Datei, ein Repo, eine Mail oder ein Transcript schreiben.

- Was es gibt: `rootnod secret list` (Namen nach Projekt gruppiert, wie freigegeben wird, Zweck; nie Werte).
- Benutzen: `rootnod run --secret ENV=<name> [--secret ENV2=<name2>] -- <befehl> …`. Der Wert landet nur in der Umgebung dieses Befehls; seine Ausgabe wird geschwärzt (`[redacted:<name>]`). Im Befehl die Variable referenzieren, z. B. `rootnod run --secret CF_API_TOKEN=infra/cloudflare -- sh -c 'curl -H "Authorization: Bearer $CF_API_TOKEN" …'`.
- Mehrere Secrets in einem `rootnod run` brauchen nur eine Freigabe am Handy. Liegt im Repo eine `.rootnod.toml`, reicht `rootnod run [--profile <p>] -- <befehl>`; sie enthält nur Namen, nie Werte (nie einen Wert dort eintragen).
- Will ein Tool den Wert als Datei (`.npmrc`, `DOCKER_CONFIG`, `GH_CONFIG_DIR`, `.pgpass`, Service-Account-JSON): `--secret-file ENV=<name>[:datei]` (Pfad der Datei in ENV) oder `--secret-dir ENV=<name>[:datei]` (Pfad des Ordners). Die Datei ist privat und nach dem Befehl weg; nicht kopieren.
- Kritische Secrets warten auf eine Freigabe am Handy (bis 5 Minuten): Tool-Timeout auf mindestens 6 Minuten setzen. „denied" oder Ablauf heißt: nicht wiederholen, sondern dem User sagen, wofür das Secret gebraucht wird.
- `rootnod secret get` gibt den Klartext aus und braucht immer eine Einzelfreigabe. Nur, wenn ein Tool den Wert zwingend über stdin braucht (für Dateien gibt es `--secret-file`), und nie in die Ausgabe.
- Die Schwärzung ist ein Netz für Versehen (`curl -v`), keine Grenze: den Wert nicht absichtlich ausgeben, umkodieren oder weiterreichen.
- `rootnod helper …` ist für Programme (git, MCP-Clients), nicht zum Aufrufen: er gibt nichts in ein Terminal oder eine Datei aus.
- Fehlt ein Secret oder klemmt etwas: `rootnod doctor`. Ein neues Secret legt nur der Owner an (`rootnod admin secret import`, über ein freigegebenes sudo).

# sudo so anfragen, dass es geprüft werden kann

Ist auf dem Host die automatische Freigabe eingeschaltet (`rootnod doctor` meldet das, wenn dein Benutzer in `secret_users` steht), liest ein Modell jede einfache sudo-Anfrage (`sudo [-u root] befehl` ohne weitere sudo-Optionen), die die Policy nicht schon erlaubt oder verbietet, sondern dem Owner vorlegen würde. Ausgenommen sind Anfragen, die zu groß sind, etwas Geschütztes nennen oder einen Wert enthalten, den die Prüfung nur geschwärzt oder verändert sähe (etwa ein Token, ein Steuerzeichen oder ein Byte, das kein UTF-8 ist, in der Befehlszeile): sie gehen ohne Modell an den Owner. Dasselbe gilt für eine gelesene Datei mit solchen Werten oder Zeichen: sie zählt als nur teilweise gelesen. Ist eine gelesene Anfrage nicht kritisch und passen feste Regeln, läuft sie ohne den Owner. Alles andere erscheint als Karte auf seinem Handy. Du musst dafür nichts einschalten, du kannst die Anfrage nur so stellen, dass sie lesbar ist.

- Frage mit einem schlichten `sudo <befehl>`. `sudo -i`, `-E`, jede andere sudo-Option, ein anderer Zielnutzer als root und `sudoedit` gehen immer an den Owner. Ein Einzeiler wie `sudo bash -c '…'` mit einer langen Kette ist ein schlichtes sudo, aber für die Prüfung schwer zu lesen und wird häufiger als kritisch bewertet. Besser ist eine Skriptdatei im Projekt, die die Prüfung ganz lesen kann.
- Lege die Schritte in eine lesbare Textdatei (Skript, Compose-Datei, Dockerfile) und nenne die Datei als Argument, zum Beispiel `sudo bash /pfad/zum/projekt/deploy.sh`. Die Datei muss in einem Verzeichnis liegen, das die Prüfung lesen darf. Welche das sind, legt der Owner am Host fest.
- Die Prüfung liest höchstens 64 KiB je Datei und wenige Dateien je Anfrage. Dateien mit Namen wie `.env`, Schlüssel oder Token liest sie nie. Halte Skripte klein und verweise nur auf Dateien, die sie lesen kann.
- Kein Binary, das du gerade gebaut hast, kein heruntergeladenes und weitergeleitetes Skript (`curl … | sh`), kein base64 und kein `eval`. Was als root läuft und kein lesbarer Text ist, soll die Prüfung als kritisch bewerten. Ein gebautes Binary installierst du nicht von Hand, sondern über ein root-eigenes Deploy-Skript, für das der Owner eine Allow-Regel anlegt.
- Nenne Dateien mit ihrem echten Pfad, ohne Symlinks, und halte ihn unter 300 Zeichen. Ein längerer Pfad lässt sich nicht prüfen.
- Ändere eine Datei nicht mehr, nachdem du gefragt hast. Der Approver hasht sie kurz vor dem Start noch einmal, und bei einer Änderung geht die Anfrage an den Owner.
- Dateien unter `/tmp` kann die Prüfung nicht sehen, denn die Units laufen mit eigenem `/tmp`. Lege Skripte für sudo ins Projekt, nicht nach `/tmp`.
- Nennt die Anfrage rootnod selbst, die sudo-, PAM- oder SSH-Konfiguration oder Werkzeuge für Benutzerkonten (`useradd` und ähnliche), geht sie immer an den Owner. Die ersten drei Themen zählen auch, wenn sie in einer Datei stehen, die die Prüfung gelesen hat. Secrets gehören nie in eine Befehlszeile, dafür gibt es `rootnod run`, und Secret-Anfragen laufen nie automatisch.
- Geht eine Anfrage an den Owner, bekommst du vor der Wartezeile eine feste Zeile `rootnod: not automatic: …`. Sie sagt, warum: kein schlichtes sudo, die Anfrage zu groß für die Prüfung, ein geschütztes Thema, ein Wert in der Befehlszeile, den die Prüfung nicht sehen konnte, eine Datei nur teilweise gelesen oder nach der Prüfung geändert, als kritisch oder als „take a look“ bewertet, das Stundenbudget der Sitzung oder des Benutzers verbraucht, für die Sitzung oder den Benutzer nach kritischen Anfragen ausgesetzt, die automatische Freigabe pausiert oder die Prüfung gerade nicht verfügbar.
- Dann tust du nichts weiter. Der Owner bekommt die Karte und entscheidet. Wiederhole die Anfrage nicht in einer Schleife und formuliere sie nicht um, um an der Prüfung vorbeizukommen. Das füllt nur das Handy des Owners, und mehrere kritische Anfragen in einer Stunde pausieren die Freigabe für deinen Nutzer.
- Wird eine Anfrage als kritisch bewertet, pausiert die automatische Freigabe für diese Agent-Sitzung. Alle weiteren Anfragen der Sitzung gehen an das Handy, bis der Approver neu startet oder der Owner `rootnod admin auto resume` ausführt. Mehrere kritische Anfragen desselben Nutzers innerhalb einer Stunde pausieren sie für alle seine Sitzungen.
- Die Prüfung braucht einige Sekunden. Warte, wie bei jedem sudo, bis es zurückkommt, und brich nicht ab.
```

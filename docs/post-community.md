# community.home-assistant.io launch post (English)

> The opening post of https://community.home-assistant.io/t/1040589, as it stood on 2026-12-28.
>
> Screenshot to attach after the "What it does" section: `images/card_en.png`. Discourse wants an
> upload, not a link: drag the file into the editor. Third-party names are greyed out.
>
> Switch the Discourse editor to Markdown mode before pasting. Every line break below is rendered
> as a line break, so each paragraph is on a single line.
>
> Title: `[Custom integration] Customs: a risk score for your custom integrations and their updates`
>
> The French version for forum.hacf.fr is in `post-hacf.md`.

---

Hi everyone,

Every custom integration runs inside the Home Assistant process, with no sandbox: it can read `secrets.yaml`, start programs or open any connection. The Marketplace installs what the author published, and nothing in Home Assistant shows you what an update changes in the code before you click Install.

**Repo:** https://github.com/dasimon135/ha-customs

### What it does

Customs reads the Python code of each installed custom integration (static analysis, nothing is run) and scores it from 0 to 100, with the findings behind it: rule, file, line, reason.

When an update is proposed, it audits only what the update changes, release zip included. Above a threshold you get a Repair with the worst findings, the new capabilities and a link to the comparison on GitHub.

A dashboard card, in English and French, lists what needs a decision. Once you have read an integration, mark it reviewed: it stays quiet until its findings change. Nothing is blocked or installed on its own.

![1000071098|292x500](upload://tIY0aTqIDu6RGSQMR36ywbDvx4N.png)

On my own install, four of twenty-one custom integrations reach the threshold, mostly for reading files like `secrets.yaml`. That does not make them malicious, only worth reading once.

**Limits:** a score is triage, not a safety certificate. JavaScript is not analysed, and no known-malicious integration was in the calibration set.

**Install:** Home Assistant 2026.10 or later. In Settings → Marketplace, add the repo as a custom repository (Integration) and install **Customs**. Restart if Home Assistant asks for it, then add it from Devices & services. The card registers itself.

Feedback welcome, false positives above all. Authors who disagree with a finding: each names its rule, so it can be argued, here or on [GitHub Issues](https://github.com/dasimon135/ha-customs/issues).

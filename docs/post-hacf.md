# forum.hacf.fr launch post (French)

> Draft for a new topic in the *Intégration* category, like BlueSight (t/83183). Post it only after
> v0.3.0 is released: the card and the reviews it describes are not in v0.2.0.
>
> Screenshot to attach after the "Ce qu'elle fait" section: `images/card_fr.png`. Discourse wants
> an upload, not a link: drag the file into the editor. Third-party names are greyed out.
>
> Switch the Discourse editor to Markdown mode before pasting. Every line break below is rendered
> as a line break, so each paragraph is on a single line.
>
> Title: `[Intégration] Customs : un score de risque pour vos intégrations custom et leurs mises à jour`
>
> The English version for community.home-assistant.io is in `post-community.md`.

---

Bonjour à tous 👋

Chaque intégration custom tourne dans le processus de Home Assistant, sans aucun bac à sable : elle peut lire `secrets.yaml`, lancer des programmes ou ouvrir n'importe quelle connexion. HACS, devenu le Marketplace, installe ce que l'auteur a publié, et rien dans Home Assistant ne vous montre ce qu'une mise à jour change dans le code avant de cliquer sur Installer.

J'ai écrit une intégration pour regarder ça à votre place. Elle s'appelle **Customs**.

## Ce qu'elle fait

Elle lit le code Python de chaque intégration custom installée (analyse statique : rien n'est exécuté) et lui donne un score de 0 à 100, avec les constats qui le justifient : règle, fichier, ligne et raison.

Quand une mise à jour est proposée, elle n'audite **que ce que la mise à jour change**. Pour les intégrations livrées en zip de release, elle compare aussi ce zip avec le tag git, car rien n'oblige les deux à correspondre.

Au-dessus d'un seuil (15 par défaut, réglable), une **réparation** apparaît dans Paramètres, avec les constats les plus graves, ce que la nouvelle version sait faire et que l'ancienne ne savait pas, et un lien vers la comparaison des deux versions sur GitHub.

Une **carte de tableau de bord**, en français et en anglais, liste ce qui demande une décision : les mises à jour au-dessus du seuil, puis les intégrations installées à relire une fois. Quand vous en avez lu une, un bouton la marque comme **revue** : elle reste silencieuse tant que ses constats ne changent pas.

Elle ne bloque aucune mise à jour et n'installe rien d'elle-même.

## Ce que ça donne chez moi

Quatre intégrations custom sur vingt et une atteignent le seuil, surtout parce qu'elles lisent des fichiers comme `secrets.yaml` ou `core.config_entries`. Ça ne les rend pas malveillantes. Ça les rend dignes d'être lues une fois, et c'est exactement à ça que sert le bouton « marquer comme revue ».

## Les limites

Un score sert à trier, ce n'est pas un certificat de sécurité : un score bas veut seulement dire que ces règles n'ont rien trouvé. Le JavaScript est compté, pas analysé. Les règles ont été calibrées sur 36 dépôts, dont aucun n'est connu pour être malveillant.

## Installation

Home Assistant 2026.10 ou plus récent. Dans HACS (le Marketplace), ajoutez `https://github.com/dasimon135/ha-customs` comme dépôt personnalisé (catégorie Intégration), installez **Customs**, redémarrez, puis Paramètres → Appareils et services → Ajouter une intégration → Customs. La carte s'enregistre toute seule.

Il existe aussi une ligne de commande (`pip install ha-customs`) et une action GitHub qui audite chaque release, pour les auteurs d'intégrations.

## Retours bienvenus

Le dépôt : https://github.com/dasimon135/ha-customs

Je suis surtout preneur de **faux positifs**. Et si vous êtes auteur et qu'un constat vous semble injuste, chacun cite sa règle pour pouvoir être discuté, ici ou dans les [issues GitHub](https://github.com/dasimon135/ha-customs/issues). Merci d'avance 🙌

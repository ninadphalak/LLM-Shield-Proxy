---
slug: /proxy/fr
title: Démarrage rapide de LLM-Shield-Proxy
sidebar_label: Démarrage rapide (français)
description: LLM-Shield-Proxy est un proxy auto-hébergé pour les API de LLM. Il remplace les données personnelles et les secrets avant qu'une requête n'atteigne le fournisseur du modèle, puis les rétablit dans la réponse en streaming. À essayer en une minute sans clé d'API, avec Docker ou pip.
keywords: [données personnelles, LLM, proxy, RGPD, masquage de données, auto-hébergé, compatible OpenAI]
---

import Tabs from '@theme/Tabs';
import TabItem from '@theme/TabItem';

<div lang="fr">

# LLM-Shield-Proxy

Cette page est une traduction de la [page de démarrage en anglais](proxy.md). Si les deux diffèrent, la page
anglaise fait foi. Toutes les pages liées et les messages du programme sont en anglais. Aucune personne de langue
maternelle française n'a encore relu cette traduction. Vous avez trouvé une erreur ?
[Signalez-la](https://github.com/ninadphalak/LLM-Shield-Proxy/issues).

LLM-Shield-Proxy est un proxy HTTP pour les API de LLM, que vous hébergez vous-même. Il remplace les données
personnelles et les secrets qu'il détecte (adresses e-mail, numéros de carte, numéros de sécurité sociale
américains, clés d'API et autres) avant qu'une requête ne parte vers le fournisseur du modèle. Il remet ensuite les
valeurs d'origine dans la réponse, en streaming ou non, avant que votre application ne la voie. Votre application
garde le SDK d'OpenAI ou d'Anthropic. Elle ne change que l'URL de base et la clé qu'elle envoie.

Les noms de personnes ne sont pas remplacés, sauf si vous configurez un
[modèle ou un service de reconnaissance des noms](features/data-protection-pii-redaction/bring-your-own-name-model.md).

C'est la méthode prise en charge. À chaque pull request, la CI exécute les commandes de la page anglaise avec les
deux SDK et un faux fournisseur. [Ce qui est testé, et comment](what-is-tested.md) présente les autres façons
d'utiliser le proxy et la manière dont chacune est testée.

## Placer le proxy devant votre fournisseur {#put-it-in-front-of-your-provider}

Le proxy a besoin de deux sortes de clés :

- `VALID_VIRTUAL_KEYS` : les clés que vos clients envoient au proxy. Toute autre clé reçoit une erreur 401.
- Les clés de vos fournisseurs, comme `OPENAI_API_KEY` et `ANTHROPIC_API_KEY` : celles que le proxy envoie au
  fournisseur. Vos clients ne les ont jamais. `-e OPENAI_API_KEY` donne au conteneur la clé déjà présente dans votre
  shell.

`sk-my-client-key` est une clé client inventée. Elle convient tant que le proxy n'écoute que sur `127.0.0.1`, comme
ici. Remplacez-la avant qu'autre chose puisse atteindre le port.

Dans Windows PowerShell, écrivez chaque commande `docker` sur une seule ligne, sans le `\`.

Un seul conteneur sert OpenAI et Anthropic. Le chemin appelé par votre client décide où va la requête. Il faut la
version 1.16.0 ou une version plus récente.

```bash
export SHIELD_ENCRYPTION_KEY=$(openssl rand -hex 32)   # once; then keep it
docker run -d --name shield -p 127.0.0.1:8000:8000 \
  -e VALID_VIRTUAL_KEYS=sk-my-client-key \
  -e SHIELD_ENCRYPTION_KEY \
  -e OPENAI_API_KEY \
  -e ANTHROPIC_API_KEY \
  ghcr.io/ninadphalak/llm-shield-proxy:latest
```

Créez la clé une seule fois et gardez-la : avec la même clé, une valeur reçoit la même valeur de remplacement au
démarrage suivant, et les conversations ouvertes continuent comme avant. Sans clé, chaque démarrage en crée
d'autres : le cache de prompts du fournisseur repart de zéro, et les modèles Claude récents refusent leur propre
réflexion précédente.

Une seule clé de fournisseur suffit, car `-e NAME` ne transmet rien quand la variable n'est pas définie :

- Avec seulement une clé Anthropic, une requête pour OpenAI reçoit HTTP 400 `provider_key_missing`, et le message
  indique la clé à définir.
- Avec seulement une clé OpenAI, une requête Claude reçoit HTTP 400 avec un message qui demande de définir
  `ANTHROPIC_API_KEY`, et rien n'est envoyé.

Gemini fonctionne de la même façon : ajoutez `-e GEMINI_API_KEY` et utilisez le SDK de Google. Azure OpenAI,
OpenRouter, Groq et les passerelles d'entreprise ne sont pas choisis d'après le chemin. Il leur faut
[un nom ou une adresse](deployment.md#a-local-model-or-another-provider-next-to-the-cloud-ones).

### OpenAI {#openai}

```python
from openai import OpenAI

client = OpenAI(api_key="sk-my-client-key", base_url="http://localhost:8000/v1")
reply = client.chat.completions.create(
    model="gpt-4o-mini",
    messages=[{"role": "user", "content": "Email the refund to sarah@example.com"}],
)
print(reply.choices[0].message.content)
```

### Anthropic {#anthropic}

Le même conteneur :

```python
from anthropic import Anthropic

client = Anthropic(api_key="sk-my-client-key", base_url="http://localhost:8000")
reply = client.messages.create(
    model="claude-sonnet-5-6",
    max_tokens=1024,
    messages=[{"role": "user", "content": "Email the refund to sarah@example.com"}],
)
print("".join(block.text for block in reply.content if block.type == "text"))
```

### Sans Docker {#without-docker}

Avec Python 3.11 ou une version plus récente, après `pip install llm-shield-proxy`. Pour Anthropic, définissez aussi
`ANTHROPIC_API_KEY`, ou définissez-la à la place de `OPENAI_API_KEY`. Ne définissez pas `UPSTREAM_BASE_URL` : ce
réglage envoie toutes les requêtes à une seule adresse.

<Tabs groupId="shell">
<TabItem value="bash" label="bash">

```bash
export VALID_VIRTUAL_KEYS=sk-my-client-key
export SHIELD_ENCRYPTION_KEY=$(python -c "import secrets; print(secrets.token_hex(32))")   # once; then keep it
export OPENAI_API_KEY=sk-your-openai-key
llm-shield-proxy --host 127.0.0.1 --port 8000
```

</TabItem>
<TabItem value="powershell" label="Windows PowerShell">

```powershell
$env:VALID_VIRTUAL_KEYS = "sk-my-client-key"
$env:SHIELD_ENCRYPTION_KEY = python -c "import secrets; print(secrets.token_hex(32))"   # once; then keep it
$env:OPENAI_API_KEY = "sk-your-openai-key"
llm-shield-proxy --host 127.0.0.1 --port 8000
```

</TabItem>
</Tabs>

### Vérifier que tout fonctionne {#check-that-it-is-working}

Le modèle a reçu une adresse inventée, et le proxy a remis `sarah@example.com` partout où la réponse la répétait. Pour
voir que le remplacement a eu lieu, regardez dans le journal du proxy ce qu'il a remplacé. La ligne contient le type
et le nombre, pas la valeur :

<Tabs groupId="shell">
<TabItem value="bash" label="bash">

```bash
docker logs shield 2>&1 | grep -o '"entity_breakdown": {[^}]*}'
```

</TabItem>
<TabItem value="powershell" label="Windows PowerShell">

```powershell
docker logs shield 2>$null | Select-String -Pattern '"entity_breakdown": \{[^}]*\}' | ForEach-Object { $_.Matches.Value }
```

</TabItem>
</Tabs>

```
"entity_breakdown": {"EMAIL": 1}
```

Avec pip, la même ligne se trouve dans la sortie du proxy, dans son terminal. Si la réponse est une erreur, son message
indique quelle clé pose problème :

| Le message commence par | Signification |
|---|---|
| `Invalid Proxy API Key` | La clé envoyée par votre client n'est pas dans `VALID_VIRTUAL_KEYS`. |
| `Upstream provider API Key is missing` | HTTP 400, ou 500 jusqu'à la version 1.15.0. La clé du fournisseur n'était pas définie dans le shell qui a démarré le proxy. |
| `/v1/messages is a path of Anthropic` (ou un autre chemin et un autre fournisseur) | HTTP 400. Le proxy n'a pas de clé pour ce fournisseur. Définissez celle que le message indique et redémarrez le proxy. |
| `Upstream provider answered HTTP 401` | Le fournisseur a refusé la clé du fournisseur. |

Pour un autre fournisseur dont l'API est compatible avec OpenAI, donnez-lui
[un nom dans `EXTRA_PROVIDERS`](deployment.md#a-local-model-or-another-provider-next-to-the-cloud-ones), ou définissez
`UPSTREAM_BASE_URL` et `UPSTREAM_API_KEY` pour lui envoyer toutes les requêtes.

### Votre propre serveur de modèles (Ollama, vLLM, LM Studio) {#a-model-server-of-your-own-ollama-vllm-lm-studio}

Votre client envoie une clé de `VALID_VIRTUAL_KEYS`, comme pour tout fournisseur. Le proxy ne la transmet pas. Si le
serveur de modèles ne demande pas de clé, il n'en faut pas non plus ici. Il y a deux façons de faire. Les deux
demandent la version 1.16.0 ou une version plus récente.

**À côté de vos fournisseurs cloud.** Donnez un nom au serveur dans
[`EXTRA_PROVIDERS`](deployment.md#a-local-model-or-another-provider-next-to-the-cloud-ones) et dirigez le client vers
`http://127.0.0.1:8000/ollama/v1` :

```bash
export VALID_VIRTUAL_KEYS=sk-my-client-key
export EXTRA_PROVIDERS="ollama=http://localhost:11434"
llm-shield-proxy --host 127.0.0.1 --port 8000
```

Si `OPENAI_API_KEY` ou `ANTHROPIC_API_KEY` est aussi définie, le même proxy sert également ces fournisseurs.

**Comme seul fournisseur.** Donnez à `UPSTREAM_BASE_URL` une adresse locale et dirigez le client vers
`http://127.0.0.1:8000/v1` :

```bash
export VALID_VIRTUAL_KEYS=sk-my-client-key
export UPSTREAM_BASE_URL=http://localhost:11434
llm-shield-proxy --host 127.0.0.1 --port 8000
```

Une adresse locale est `localhost`, `host.docker.internal`, une adresse IP de bouclage ou privée, ou un nom sans point,
comme le service Compose `ollama`. Toute autre adresse demande `UPSTREAM_API_KEY` ou un nom dans `EXTRA_PROVIDERS`.

Dans Windows PowerShell, écrivez `$env:UPSTREAM_BASE_URL = "http://localhost:11434"`, et de même pour les autres.
Jusqu'à la version 1.15.0, seule la seconde façon existe, et elle demande aussi `UPSTREAM_API_KEY=unused`.

Nous avons lancé Ollama 0.40.26 avec le modèle `qwen2.5:0.5b` une fois à la main, sous Windows, avec le proxy sur le
même ordinateur et dans Docker Desktop. Les autres serveurs compatibles avec OpenAI, comme vLLM et LM Studio, n'ont été
testés qu'avec un faux serveur.

Quand le proxy tourne dans Docker, `localhost` est le conteneur lui-même, et la requête reçoit HTTP 503,
`Could not connect to the upstream provider`. Utilisez `host.docker.internal` pour votre machine :

```bash
docker run -d --name shield -p 127.0.0.1:8000:8000 \
  --add-host=host.docker.internal:host-gateway \
  -e VALID_VIRTUAL_KEYS=sk-my-client-key \
  -e UPSTREAM_BASE_URL=http://host.docker.internal:11434 \
  ghcr.io/ninadphalak/llm-shield-proxy:latest
```

Avec un fournisseur nommé, écrivez `-e EXTRA_PROVIDERS=ollama=http://host.docker.internal:11434` à la place de la ligne
`UPSTREAM_BASE_URL`. Aucun autre réglage n'est nécessaire pour atteindre une adresse privée définie dans l'un ou
l'autre.

Sous Linux, c'est `--add-host` qui fait fonctionner ce nom. Même ainsi, un serveur de modèles qui n'écoute que sur
`127.0.0.1` reste inaccessible. Faites écouter le serveur de modèles sur une adresse que le conteneur peut atteindre
(pas sur un réseau auquel vous ne faites pas confiance), ou donnez au proxy le réseau de l'hôte :

```bash
docker run -d --name shield --network host \
  -e HOST=127.0.0.1 \
  -e VALID_VIRTUAL_KEYS=sk-my-client-key \
  -e UPSTREAM_BASE_URL=http://127.0.0.1:11434 \
  ghcr.io/ninadphalak/llm-shield-proxy:latest
```

Si `HTTP_PROXY` est définie là où tourne le proxy, ajoutez `localhost` ou le nom d'hôte du serveur de modèles à
`NO_PROXY`. Sinon, les requêtes vers votre serveur de modèles passent par ce proxy HTTP.

### Les requêtes que le proxy ne traite pas {#requests-the-proxy-does-not-handle}

L'envoi de fichiers, la transcription audio, la retouche d'images et les sessions Realtime ne passent pas par le proxy.
Voyez [quoi faire à la place](limitations.md#requests-it-does-not-handle).

Pour donner à une application ou à une tâche d'autres règles de remplacement, voyez
[Puis-je exclure une requête ?](policies.md#can-i-exclude-a-request)

### Les données personnelles que le modèle écrit lui-même {#personal-data-the-model-writes-itself}

Le proxy remet les valeurs que contenait votre requête. Il ne remplace pas les données personnelles que le modèle écrit
de lui-même, sauf si vous définissez `ENABLE_RESPONSE_PII_REDACTION=true`. Voyez [Déploiement](deployment.md).

### Si votre prompt système contient des coordonnées {#if-your-system-prompt-holds-contact-details}

Une valeur de votre **prompt système** ne revient pas. Un robot d'assistance dont le prompt dit « write to
help@acme.com » donne au client une adresse ou un numéro de téléphone inventés qui ont l'air vrais. Une adresse e-mail
inventée utilise un domaine réservé comme `example.com` : un message envoyé là n'arrive chez personne. Un numéro de
téléphone inventé peut exister réellement. Si votre prompt contient des coordonnées, choisissez l'une de ces solutions :

- Indiquez vos propres coordonnées, pour qu'elles ne soient jamais remplacées :
  `REDACTION_ALLOW_VALUES="help@acme.com,415-555-2671,(415) 555-2671"`. C'est la solution simple. Écrivez chaque valeur
  exactement comme dans le prompt : un numéro de téléphone écrit autrement est une autre valeur, donc indiquez toutes
  les écritures que le prompt utilise. Le fournisseur voit alors ces valeurs.
- Définissez `SYSTEM_PROMPT_VALUES=restore` si le prompt ne contient que des données de votre propre entreprise. Le
  fournisseur voit des valeurs de remplacement et la réponse contient les vraies. N'utilisez pas ce réglage si le prompt
  contient les données d'autres personnes, comme des documents trouvés par une recherche, ou une clé ou un mot de
  passe : l'utilisateur final peut se faire donner toute valeur présente dans le prompt système.

En savoir plus :
[les valeurs d'un prompt système](features/data-protection-pii-redaction/request-field-coverage.md#values-of-a-system-prompt).

Est-ce que cela a marché du premier coup ? Sinon,
[dites-moi ce qui manquait](https://github.com/ninadphalak/LLM-Shield-Proxy/issues/new?template=first-run-feedback.yml).

## Voir le résultat en une minute, sans clé d'API {#see-it-work-in-one-minute-with-no-api-key}

Installez le paquet dans un environnement virtuel, puis lancez la démo. Pour désinstaller, supprimez l'environnement
virtuel : cela retire le proxy et tous les paquets installés avec lui.

<Tabs groupId="shell">
<TabItem value="bash" label="bash">

```bash
python -m venv shield-venv
. shield-venv/bin/activate
pip install llm-shield-proxy
llm-shield-proxy demo
```

</TabItem>
<TabItem value="powershell" label="Windows PowerShell">

```powershell
python -m venv shield-venv
.\shield-venv\Scripts\pip install llm-shield-proxy
.\shield-venv\Scripts\llm-shield-proxy demo
```

</TabItem>
</Tabs>

La démo démarre sur votre machine le proxy, avec les réglages par défaut, et un faux fournisseur de modèle. Elle envoie
une requête de chat à travers le proxy, puis affiche ce que votre application a envoyé, ce que le fournisseur a reçu et
ce que votre application a reçu en retour :

```
Your app sent:
  Please reply to jane.doe@example.com or call +1 415 555 0123. My card is 4111 1111 1111 1111 and the deploy key is AKIAIOSF...

The provider received:
  Please reply to amaxwell@example.net or call +7 558 890 4669. My card is 3538062984274451 and the deploy key is AKIAZS4J...

Your app got back:
  The provider read: Please reply to jane.doe@example.com or call +1 415 555 0123. My card is 4111 1111 1111 1111 and the deploy key is AKIAIOSF...
```

Les valeurs inventées changent à chaque lancement, et les clés sont abrégées sur cette page. Sous les trois blocs, la
démo affiche chaque type remplacé, le temps ajouté par le proxy (la médiane de 5 requêtes sur votre machine) et une ligne
qui rappelle que les noms de personnes ne sont pas détectés avec les réglages par défaut. Essayez votre propre texte avec
`llm-shield-proxy demo --text "..."`, une réponse en streaming avec `--stream`, et une sortie JSON avec `--json`. Le code
de sortie 0 signifie que chaque valeur de l'exemple a été remplacée avant le fournisseur et rétablie pour votre
application. Avec `--text`, il ne concerne que les valeurs trouvées par les réglages par défaut. La démo demande
llm-shield-proxy 1.9.0 ou une version plus récente. Toutes les commandes sont sur la page
[ligne de commande](cli.md).

## Lancer un test de fuite, sans clé d'API {#run-a-leak-check-with-no-api-key}

Les deux méthodes démarrent le proxy et lancent un test de fuite à travers lui. Le test envoie des adresses e-mail, des
numéros de carte, des numéros de sécurité sociale américains et des clés d'API synthétiques. Il joue lui-même le rôle du
fournisseur du modèle, et voit donc exactement ce que le proxy a transmis. Aucun vrai modèle n'est appelé.

### Avec Docker {#with-docker}

Supprimez d'abord le conteneur d'un lancement précédent : `docker rm -f shield`.

```bash
docker run -d --name shield -p 127.0.0.1:8000:8000 \
  -e VALID_VIRTUAL_KEYS=sk-shield-demo \
  -e UPSTREAM_BASE_URL=http://127.0.0.1:8765 \
  -e UPSTREAM_API_KEY=unused \
  ghcr.io/ninadphalak/llm-shield-proxy:latest

docker exec shield pii-leak-benchmark selfcheck --wait 60 \
  --target-base-url http://127.0.0.1:8000/v1 --target-api-key sk-shield-demo
```

L'image contient déjà le test, il n'y a donc rien d'autre à installer. Avec `--wait 60`, le test attend jusqu'à
60 secondes que le proxy réponde. Si le proxy ne démarre pas, le test s'arrête avec une ligne et le code de sortie 2, et
le journal du proxy dit pourquoi. `--wait` demande pii-leak-benchmark 0.8.0 ou une version plus récente.

### Avec pip {#with-pip}

Lancez-le dans un nouveau dossier vide, hors de votre projet : le proxy d'essai lit un fichier `.env` dans son dossier ou
au-dessus. Les trois premiers réglages évitent que des entrées de test n'arrivent dans un vrai journal d'audit ou un vrai
collecteur de télémétrie.

```bash
pip install llm-shield-proxy

AUDIT_DURABILITY=best_effort AUDIT_DURABLE_PATH= TELEMETRY_ENABLED=false \
  UPSTREAM_BASE_URL=http://127.0.0.1:8765 UPSTREAM_API_KEY=unused VALID_VIRTUAL_KEYS=sk-demo llm-shield-proxy --host 127.0.0.1 --port 4000 &

pii-leak-benchmark selfcheck --wait 60 --target-base-url http://127.0.0.1:4000/v1 --target-api-key sk-demo
```

Il faut Python 3.11 ou une version plus récente. Dans Windows PowerShell, utilisez la
[version PowerShell](conformance/ci.mdx).

### Ce que vous devriez voir {#what-you-should-see}

```
  CLEAN

  No fixture value reached the upstream; required restore checks passed.
```

Le rapport indique ensuite les types de données testés et ce qui n'a pas été testé. `NOT MEASURED` signifie que le test
n'a reçu aucun trafic du proxy : vérifiez que le proxy tourne toujours, puis relancez la dernière commande. Arrêtez
l'essai avec `docker rm -f shield`, ou `kill %1` avec pip.

## Comment les éléments s'assemblent {#how-the-pieces-fit}

| | Ce que c'est | Qui l'utilise | Comparaison |
| :--- | :--- | :--- | :--- |
| [La spécification](conformance/specification-v1.md) | Un recueil de règles écrites, avec des schémas JSON pour les rapports. Aucun code exécutable. | Toute personne qui définit ce que « sûr » veut dire pour le remplacement en streaming | La norme de sécurité |
| [`pii-leak-benchmark`](conformance/index.md) | Un testeur extérieur. Il parle en HTTP à une passerelle en marche, joue le client et le fournisseur du modèle, et note ce qui a fui. | Les auditeurs, les chercheurs et les équipes qui vérifient leur propre passerelle | Le laboratoire de crash-test |
| [`chunk-invariance`](chunk-invariance.md) | Une bibliothèque de test à ajouter à votre propre suite de tests : la sortie ne doit pas dépendre du découpage du flux | Les développeurs de filtres de streaming | La jauge sur la chaîne de production |
| LLM-Shield-Proxy | Une passerelle de confidentialité qui fonctionne | Toute personne qui a besoin d'un filtre, ou d'une passerelle à laquelle se comparer | Une voiture construite selon la norme |

Le proxy passe par le même laboratoire que toute autre passerelle. `pip install pii-leak-benchmark` et
`pip install chunk-invariance` s'installent chacun séparément, sans le proxy. `pip install llm-shield-proxy` installe
aussi `pii-leak-benchmark`.

## Étapes suivantes {#next-steps}

| Vous voulez | Lisez (en anglais) |
| :--- | :--- |
| l'utiliser dans Docker ou Kubernetes | [Déploiement](deployment.md) |
| voir quels types de données il trouve | [Types pris en charge](features/data-protection-pii-redaction/supported-pii-types.md) |
| comprendre sa conception | [Architecture](architecture.md) |
| voir ce qui est testé, et comment | [Ce qui est testé](what-is-tested.md) |
| savoir ce qu'il ne fait pas | [Limites](limitations.md) |
| l'utiliser depuis LiteLLM | [Fonctionnement derrière LiteLLM](features/litellm-integration.md) |
| l'utiliser avec Open WebUI, LangChain ou LlamaIndex | [Intégrations](integrations.md) |
| le placer devant un agent de programmation : Claude Code, Codex CLI, Aider, Continue ou Cline | [Agents de programmation](coding-agents.md) |
| le vérifier vous-même | [Test de fuite](conformance/index.md) |
| lire un guide qui ne demande pas le produit | [Articles](/articles) |

</div>

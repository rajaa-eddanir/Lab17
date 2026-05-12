# LAB 17 — OWASP UnCrackable Android Level 3 : Reverse Engineering & Secret Extraction

**Auteure :** Rajaa Eddanir  

---

## Vue d'ensemble

 L'objectif est de résoudre le challenge *UnCrackable Level 3* en combinant analyse statique du bytecode Java et du code natif ARM, puis en patchant l'APK pour neutraliser ses défenses avant d'extraire le mot de passe secret.


---

##  Environnement de travail

| Outil | Version | Usage |
|---|---|---|
| `apktool` | 3.0.2 | Décompilation / recompilation APK |
| `JADX` | latest | Décompilation Java du bytecode DEX |
| `Ghidra` | NSA | Désassemblage de `libfoo.so` |
| `ADB` | Android SDK | Communication avec l'émulateur |
| `apksigner` | SDK 36.1.0 | Re-signature de l'APK modifié |
| `Python 3` | 3.x | Déchiffrement XOR du secret |


---

## Étapes de réalisation

---

### 🔹 Étape 1 — Décompilation de l'APK

La première action est d'extraire le contenu de l'APK pour accéder au bytecode Smali et aux ressources embarquées.

```bash
apktool d UnCrackable-Level3.apk -o uncrackable3
```

![Décompilation avec apktool](LAB/apktool.png)

---

### 🔹 Étape 2 — Lecture du code Java décompilé (JADX)

#### 2.1 — `onCreate` : cartographie des mécanismes de défense

![Analyse de onCreate dans JADX](LAB/oncreate.png)

L'inspection de `MainActivity` dans JADX révèle plusieurs couches de protection activées dès le démarrage :

**Anti-debugger actif :**
Une `AsyncTask` surveille en permanence la connexion d'un débogueur. Dès que `Debug.isDebuggerConnected()` retourne `true`, `onPostExecute` affiche "Debugger detected!" et appelle `System.exit(0)`.

**Anti-root et vérification d'intégrité :**
La ligne 99 enchaîne trois vérifications root (`checkRoot1`, `checkRoot2`, `checkRoot3`), une détection de mode debug (`IntegrityCheck.isDebuggable`) et un contrôle de la variable `tampered`. Tout résultat positif déclenche l'affichage de "Rooting or tampering detected."

**Clé XOR passée au natif :**
`init(xorkey.getBytes())` transfère la clé XOR en mémoire native dès le démarrage — avant toute interaction utilisateur.

#### 2.2 — `verifyLibs` : vérification CRC des fichiers natifs

![Méthode verifyLibs dans JADX](LAB/verifylibs.png)

`verifyLibs()` calcule les checksums CRC32 attendus pour chaque architecture (`armeabi-v7a`, `arm64-v8a`, `x86`, `x86_64`) et les compare aux valeurs réelles lues depuis le ZIP de l'APK. Une divergence positionne `tampered = 31337`, ce qui bloquera l'application. La même vérification s'applique à `classes.dex` via la méthode `baz()`.

#### 2.3 — Chargement de la librairie native

![Chargement de libfoo.so](LAB/libfoo.png)

Le bloc `static` en fin de classe confirme que `System.loadLibrary("foo")` charge `libfoo.so` au démarrage. La méthode `verify()` passe ensuite la saisie utilisateur à `check_code()`, implémentée nativement, pour comparaison avec le secret stocké en mémoire.

---

### 🔹 Étape 3 — Analyse de `libfoo.so` avec Ghidra

L'analyse de `libfoo.so` dans Ghidra permet de localiser la fonction `FUN_001012c0`, responsable du stockage et de la comparaison du secret.

L'examen du listing désassemblé révèle un tableau de bytes encodés en **Little-Endian** et une routine de décodage **XOR byte par byte** utilisant la clé transmise depuis Java.

**Données extraites depuis le binaire natif :**
```
1d 08 11 13 0f 17 49 15 0d 00 03 19 5a 1d 13 15 08 0e 5a 00 17 08 13 14
```

**Clé XOR identifiée dans `onCreate` :**
```
pizzapizzapizzapizzapizz   (24 octets)
```

---

### 🔹 Étape 4 — Reconstruction du secret par déchiffrement XOR

Un script Python applique l'opération XOR inverse pour retrouver le plaintext du secret.

![Script Python de décodage](LAB/script%20py.png)

```python
# Données extraites de FUN_001012c0 (Little-Endian)
encoded_hex = "1d0811130f1749150d0003195a1d1315080e5a0017081314"
encoded_bytes = bytes.fromhex(encoded_hex)

# Clé XOR récupérée dans onCreate (Java)
xor_key = b"pizzapizzapizzapizzapizz"  # 24 octets

# Déchiffrement : XOR byte par byte
secret = bytes(a ^ b for a, b in zip(encoded_bytes, xor_key))

print("----------------------------------------")
print(f"🔑 Clé secrète : {secret.decode()}")
print("----------------------------------------")
```

**Résultat :**

![Résultat du décodage XOR](LAB/secret.png)

```
🔑 Clé secrète : making owasp great again
```

---

### 🔹 Étape 5 — Patch de l'APK et neutralisation des protections

Le patch est réalisé directement au niveau Smali, sans recourir à Frida, pour une approche purement statique.

**Modifications apportées aux fichiers Smali :**

| Cible | Action |
|---|---|
| Boucle `AsyncTask` (anti-debug) | Retour immédiat `return-void` avant la boucle |
| Conditions `checkRoot1/2/3` | Remplacement par `const/4 v0, 0x0` (toujours faux) |
| Méthode `verifyLibs()` | Retour immédiat avant tout calcul CRC |
| Variable `tampered` | Initialisation forcée à `0` |

**Recompilation et re-signature :**

```bash
# Recompilation du projet Smali patché
apktool b uncrackable3 -o patched.apk

# Re-signature avec le keystore debug Android SDK
apksigner sign --ks "%USERPROFILE%\.android\debug.keystore" patched.apk
```

![Re-signature de l'APK patché](LAB/apksign.png)

---

### 🔹 Étape 6 — Déploiement sur l'émulateur

```bash
# Suppression de la version originale
adb uninstall owasp.mstg.uncrackable3

# Installation de la version patchée
adb install -r patched.apk
```

![Installation via ADB](LAB/adb_install.png)

L'installation se déroule en deux phases (Incremental Install puis Streamed Install) et se termine par `Success`.

---

### 🔹 Étape 7 — Validation finale du secret

L'application patchée démarre sans déclencher aucune des protections. Le champ de saisie est accessible immédiatement.

![Application patchée — accès déverrouillé](LAB/bypass_root.png)

Le secret `making owasp great again` est saisi puis soumis via le bouton VERIFY.

![Validation réussie](LAB/validation.png)

La boîte de dialogue **"Success! — This is the correct secret."** confirme la résolution complète du challenge.

---

## Synthèse des protections et contournements

| Protection | Implémentation | Technique de bypass |
|---|---|---|
| Anti-debugger | `AsyncTask` + `Debug.isDebuggerConnected()` + `System.exit(0)` | Neutralisation Smali de la boucle |
| Anti-root | `RootDetection.checkRoot1/2/3()` | Forçage des retours à `false` |
| Détection de débogage | `IntegrityCheck.isDebuggable()` | Forçage du retour à `false` |
| Vérification d'intégrité CRC | `verifyLibs()` sur `libfoo.so` et `classes.dex` | Retour immédiat avant calcul |
| Secret natif chiffré | XOR dans `libfoo.so` (`FUN_001012c0`) | Déchiffrement statique via Ghidra + Python |

---

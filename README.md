# LAB 14 — Bypass Root Detection : Techniques Dynamiques avec Frida, Objection et Hooks Natifs

**Cours : Sécurité des applications mobiles**
**Étudiante : CHAIMAA ELGADAOUI**

## Objectifs

Dans ce lab, j'ai exploré trois approches complémentaires pour 
bypasser la détection de root sur Android :

| Outil | Rôle |
|---|---|
| **Frida** | Injection de scripts JS personnalisés |
| **Objection** | Bypass automatique en une commande |
| **frida-trace** | Découverte des appels natifs |

---

## Prérequis réutilisés

| Outil | Version |
|---|---|
| Python | 3.11.9 |
| frida | 17.9.11 |
| frida-tools | 14.8.2 |
| Objection | 1.12.4 |
| ADB | 37.0.0-14910828 |
| Émulateur | Pixel 52 API 30 x86_64 |
| App cible | RootBeer Sample |

---
## Étape 1 — Environnement (réutilisé des LABs précédents)

| Outil | Version |
|---|---|
| Python | 3.11.9 |
| frida | 17.9.11 |
| frida-tools | 14.8.2 |
| Objection | 1.12.4 |
| ADB | 37.0.0-14910828 |
| Émulateur | Pixel 52 API 30 x86_64 |

## Étape 2 — Démarrage de frida-server

```bash
adb root
adb shell "nohup /data/local/tmp/frida-server -l 0.0.0.0 >/dev/null 2>&1 &"
frida-ps -Uai
```

![frida-ps -Uai](screenshots/SS-01.png)

## Étape 3 — Test d'injection Frida basique

J'ai créé un script minimal `hello.js` pour vérifier que Frida
peut bien s'injecter dans l'app RootBeer :

```javascript
Java.perform(function () {
  console.log("[+] Script injecté: Java.perform OK");
});
```

```bash
frida -U -f com.scottyab.rootbeer.sample -l hello.js
# Spawned 'com.scottyab.rootbeer.sample'. Resuming main thread!
# [+] Script injecté: Java.perform OK
```

![hello.js injecté avec succès](screenshots/SS-02.png)

**Frida opérationnel — injection Java.perform confirmée.**

## Étape 4 — Bypass Java avec Frida

### État AVANT bypass
J'ai d'abord lancé RootBeer sans instrumentation — l'app affichait
**ROOTED*** avec deux détections en rouge : **SU Binary** et **Dangerous Props**.

![RootBeer AVANT bypass](screenshots/SS-03.png)

### Création du script bypass_root_basic.js

J'ai créé un script Frida qui neutralise 3 vecteurs de détection Java :
- `Build.TAGS` → forcé à `release-keys`
- `RootBeer.isRooted()` → forcé à `false`
- `File.exists()` → retourne `false` pour les chemins suspects

```javascript
const suspiciousPaths = [
  "/system/bin/su", "/system/xbin/su", "/sbin/su", "/system/su",
  "/system/app/Superuser.apk", "/system/app/SuperSU.apk",
  "/system/bin/busybox", "/system/xbin/busybox"
];

Java.perform(function () {
  // 1) Build.TAGS
  const Build = Java.use("android.os.Build");
  Object.defineProperty(Build, "TAGS", { 
    get: function() { return "release-keys"; } 
  });
  console.log("[+] Build.TAGS -> release-keys");

  // 2) RootBeer
  const RB = Java.use("com.scottyab.rootbeer.RootBeer");
  RB.isRooted.implementation = function(){ 
    console.log("[+] RootBeer.isRooted -> false"); 
    return false; 
  };

  // 3) File.exists()
  const File = Java.use("java.io.File");
  File.exists.implementation = function () {
    const p = this.getAbsolutePath();
    if (suspiciousPaths.indexOf(p) !== -1) { 
      console.log("[+] File.exists bypass:", p); 
      return false; 
    }
    return this.exists.call(this);
  };

  console.log("[+] Bypass Java installe");
});
```

### Exécution
```bash
frida -U -f com.scottyab.rootbeer.sample -l bypass_root_basic.js
```
### Logs du bypass (extrait)
```
[+] Build.TAGS -> release-keys
[+] Bypass Java installe
[+] File.exists bypass: /system/bin/busybox
[+] File.exists bypass: /system/xbin/busybox
[+] File.exists bypass: /sbin/su
[+] File.exists bypass: /system/bin/su
[+] File.exists bypass: /system/xbin/su
```

![bypass_root_basic.js — hooks File.exists actifs](screenshots/SS-04.png)

**5 chemins suspects bloqués — hooks Java opérationnels.**
### Résultat APRÈS bypass Java uniquement

| Check | Résultat |
|---|---|
| SU Binary | ❌ **Encore détecté** |
| Dangerous Props | ❌ **Encore détecté** |
| Tous les autres | ✅ Bypassés |

![bypass Java partiel — 2 checks natifs résistants](screenshots/SS-05.png)

> Le script Java neutralise la majorité des checks mais 
> **SU Binary** et **Dangerous Props** utilisent des appels 
> natifs C/C++ — nécessite `bypass_native.js`.

## Étape 4 — Bypass avec Frida (scripts personnalisés)

### Scripts créés

| Script | Rôle |
|---|---|
| `hello.js` | Test d'injection basique |
| `bypass_root_basic.js` | Hooks Java (Build.TAGS, File.exists, RootBeer) |
| `bypass_native.js` | Hooks natifs (open, openat, access, stat, lstat) |
| `bypass_props.js` | Hook SystemProperties Java |
| `bypass_rootbeer_full.js` | Hook toutes les méthodes RootBeer |
| `bypass_props_native.js` | Hook __system_property_get natif |

### Exécution combinée
```bash
frida -U -f com.scottyab.rootbeer.sample \
  -l bypass_root_basic.js \
  -l bypass_native.js \
  -l bypass_props.js \
  -l bypass_rootbeer_full.js \
  -l bypass_props_native.js
```

### Logs obtenus
```
[+] Hooked open / openat / access / stat / lstat
[+] Native hooks installed
[+] Build.TAGS -> release-keys
[+] Bypass Java installe
[+] SystemProperties hooked
[+] RootBeer full bypass installed
[+] File.exists bypass: /system/bin/busybox
[+] File.exists bypass: /system/xbin/su
[+] Blocked open -> /sbin/su
[+] Blocked open -> /system/bin/su
[+] Blocked open -> /system/xbin/su
```

![Frida — hooks actifs](screenshots/SS-06.png)

### Résultat APRÈS bypass Frida

| Check | Résultat |
|---|---|
| Root Management Apps | ✅ |
| Potentially Dangerous Apps | ✅ |
| Root Cloaking Apps | ✅ |
| TestKeys | ✅ |
| BusyBoxBinary | ✅ |
| SU Binary | ✅ Bypassé |
| 2nd SU Binary check | ✅ |
| For RW Paths | ✅ |
| Dangerous Props | ❌ Résiste (check natif profond) |
| Root via native check | ✅ |
| SE Linux Flag Is Enabled | ✅ |
| Magisk specific checks | ✅ |

![Frida bypass — 11/12 checks](screenshots/SS-07.png)

> **Dangerous Props** résiste car il utilise `__system_property_get` 
> à un niveau système très bas, difficile à intercepter via Frida seul.

---

## Étape 5 — Comparaison avec Objection

Objection gère ce cas avec `android root disable` :

```bash
objection -g com.scottyab.rootbeer.sample explore
# android root disable
```

![Objection — NOT ROOTED 12/12](screenshots/SS-08.png)

### Bilan comparatif

| Outil | Checks bypassés | Complexité |
|---|---|---|
| **Frida pur** | 11/12 | ⭐⭐⭐ Nécessite plusieurs scripts |
| **Objection** | 12/12 | ⭐ Une seule commande |
| **Medusa** | 12/12 | ⭐⭐ Module prêt à l'emploi |

> Frida offre le **contrôle maximal** mais nécessite plus de travail.
> Objection et Medusa sont plus rapides pour des bypasses standards.
---

## Conclusion

Dans ce lab, j'ai comparé trois approches pour bypasser la détection 
de root de RootBeer Sample sur Android :

**Avec Frida pur**, j'ai créé 5 scripts JS personnalisés qui hookent 
les méthodes Java (`Build.TAGS`, `File.exists`, `Runtime.exec`) et 
les appels natifs (`open`, `openat`, `stat`). Cette approche m'a 
permis de comprendre précisément chaque vecteur de détection, mais 
elle nécessite plus de travail et n'a neutralisé que **11/12 checks** — 
`Dangerous Props` résiste car il utilise `__system_property_get` 
à un niveau système très bas.

**Avec Objection**, une seule commande `android root disable` a suffi 
à neutraliser **12/12 checks**, y compris `Dangerous Props`.

### Ce que j'ai appris

- La détection de root opère sur **deux niveaux** : Java et natif C/C++
- Frida permet un contrôle fin mais demande une bonne connaissance 
  des API Android
- `Process.getModuleByName("libc.so").enumerateExports()` est 
  nécessaire sur cet émulateur x86_64 à la place de `Module.findExportByName`
- Objection et Medusa sont des surcouches qui automatisent des 
  techniques Frida complexes



---

## Réalisé par CHAIMAA ELGADAOUI
*LAB 14 — Sécurité des applications mobiles*
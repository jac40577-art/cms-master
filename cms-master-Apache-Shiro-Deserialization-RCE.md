## Vulnerability Introduction

DDXJ-CMS (cms-master) uses Apache Shiro **1.2.4**, which is affected by **CVE-2016-4437 (Shiro-550)**: when processing the `rememberMe` cookie, Shiro decrypts it with a built-in fixed default AES key and then performs native Java deserialization (`ObjectInputStream.readObject()`).

The project does not customize `rememberMeManager` or change the default key, and login explicitly enables rememberMe. Therefore, an attacker can craft a malicious `rememberMe` cookie using the public default key and trigger deserialization in any unauthenticated request, ultimately leading to remote code execution.

Gitee: https://gitee.com/hejunhui/cms

Advisory URL：https://gitee.com/hejunhui/cms/issues/IL0LFZ

## Vulnerability Analysis

### 1. Version

shiro-core / shiro-spring / shiro-web are all 1.2.4:

cms-master\ddxj-cms\pom.xml

![Version](https://raw.githubusercontent.com/jac40577-art/cms-master/main/images3/%E7%89%88%E6%9C%AC.png)

### 2. Default key not customized

`ShiroConfig` only creates `DefaultWebSecurityManager` and sets the `SessionManager`; no `setRememberMeManager`, `setCipherKey`, or custom `CookieRememberMeManager` is used anywhere in the project, so Shiro's default `CookieRememberMeManager` and default key are used:

```
Base64: kPH+bIxk5D2deZiIxcaaaA==
```

The `securityManager` method in cms-master\ddxj-cms\src\main\java\net\zn\ddxj\config\shiro\ShiroConfig.java

![Default key](https://raw.githubusercontent.com/jac40577-art/cms-master/main/images3/%E9%BB%98%E8%AE%A4%E5%AF%86%E9%92%A5.png)

### 3. rememberMe enabled

Login calls `token.setRememberMe(true)`, and the server issues/processes the `rememberMe` cookie (the response header shows `Set-Cookie: rememberMe=deleteMe`), indicating that the rememberMe mechanism is enabled.

### 4. Call chain

```text
[HTTP] Any request (no login required)
        Cookie: rememberMe=<Base64( AES( malicious serialized object ) )>
            ↓
Shiro Filter → DefaultWebSecurityManager
            ↓
AbstractRememberMeManager.getRememberedPrincipals()
            ↓  getRememberedSerializedIdentity()    /* Base64-decode the cookie */
            ↓  decrypt(bytes)                        /* AES decrypt with the default key */
            ↓  deserialize(serialized)               /* ObjectInputStream.readObject() */
            ↓
[Malicious gadget chain] Arbitrary code execution
```

## Reproduction

**1. Confirm version and default key**

Confirm that the target uses Shiro 1.2.4 and that the default key `kPH+bIxk5D2deZiIxcaaaA==` has not been changed.

**2. Verification**

Login page

![Page](https://raw.githubusercontent.com/jac40577-art/cms-master/main/images3/%E9%A1%B5%E9%9D%A2.png)

Capture the login request

![Login](https://raw.githubusercontent.com/jac40577-art/cms-master/main/images3/%E7%99%BB%E5%BD%95.png)

Use the shiro_attack-4.7.0-SNAPSHOT-all.jar tool to verify command execution.

Target: http://127.0.0.1:8986/worker-cms/cms/login.htm, specify the key kPH+bIxk5D2deZiIxcaaaA==, and identify the gadget chain as CommonsBeanutils1.

![Verification 11](https://raw.githubusercontent.com/jac40577-art/cms-master/main/images3/%E9%AA%8C%E8%AF%8111.png)

Execute the whoami command via the CommonsBeanutils1 chain to obtain the administrator account.

![Verification 2](https://raw.githubusercontent.com/jac40577-art/cms-master/main/images3/%E9%AA%8C%E8%AF%812.png)

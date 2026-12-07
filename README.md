# webcrypto-liner

[![license](https://img.shields.io/badge/license-MIT-green.svg?style=flat)](https://raw.githubusercontent.com/PeculiarVentures/webcrypto-liner/master/LICENSE)
[![npm version](https://badge.fury.io/js/webcrypto-liner.svg)](https://badge.fury.io/js/webcrypto-liner)
[![test](https://github.com/PeculiarVentures/webcrypto-liner/actions/workflows/test.yml/badge.svg?branch=master)](https://github.com/PeculiarVentures/webcrypto-liner/actions/workflows/test.yml)
[![Coverage Status](https://coveralls.io/repos/github/PeculiarVentures/webcrypto-liner/badge.svg?branch=master)](https://coveralls.io/github/PeculiarVentures/webcrypto-liner?branch=master)

[![NPM](https://nodei.co/npm/webcrypto-liner.png)](https://nodei.co/npm/webcrypto-liner/)

A polyfill for WebCrypto that "smooths out" the rough-edges in existing User Agent implementations.

Though WebCrypto is well [supported across browsers](http://caniuse.com/cryptography), several browsers still have prefixed and buggy implementations. Additionally, they do not always support the same algorithms, for example, Edge does not support SHA1 or ECC while both Firefox and Chrome do.

**NOTE**: If you are not familiar with how to use the various capabilities of WebCrypto see [this great example page](https://github.com/diafygi/webcrypto-examples).

## Browsers support

| [<img src="https://raw.githubusercontent.com/alrra/browser-logos/master/src/edge/edge_48x48.png" alt="IE / Edge" width="24px" height="24px" />](http://godban.github.io/browsers-support-badges/)</br> Edge | [<img src="https://raw.githubusercontent.com/alrra/browser-logos/master/src/firefox/firefox_48x48.png" alt="Firefox" width="24px" height="24px" />](http://godban.github.io/browsers-support-badges/)</br>Firefox | [<img src="https://raw.githubusercontent.com/alrra/browser-logos/master/src/chrome/chrome_48x48.png" alt="Chrome" width="24px" height="24px" />](http://godban.github.io/browsers-support-badges/)</br>Chrome | [<img src="https://raw.githubusercontent.com/alrra/browser-logos/master/src/safari/safari_48x48.png" alt="Safari" width="24px" height="24px" />](http://godban.github.io/browsers-support-badges/)</br>Safari |
| ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| last 2 versions                                                                                                                                                                                             | last 2 versions                                                                                                                                                                                                   | last 2 versions                                                                                                                                                                                               | last 2 versions                                                                                                                                                                                               | last 2 versions | last 2 versions | last 2 versions |

## Information

`webcrypto-liner` is a wrapper for WebCrypto designed to address these issues, at the same time it was designed to be modular so that it can also be used for testing the addition of new algorithms to WebCrypto in the future.

Intentionally `webcrypto-liner` does not implement any cryptography though it does consume libraries that do. We strongly recommend you read "[What’s wrong with in-browser cryptography?](https://tonyarcieri.com/whats-wrong-with-webcrypto)" before using this library.

The libraries `webcrypto-liner` relies on include:

| Package                                                              | Description                                                                                                                                                                                               | Size        | Optional |
| -------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------- | -------- |
| [asmcrypto.js](https://github.com/vibornoff/asmcrypto.js/)           | A [performant](https://medium.com/@encryb/comparing-performance-of-javascript-cryptography-libraries-42fb138116f3) JavaScript implementation of popular cryptographic utilities with performance in mind. | 131&#160;KB | Yes      |
| [elliptic](https://github.com/indutny/elliptic)                      | Fast Elliptic Curve Cryptography in plain javascript                                                                                                                                                      | 130&#160;KB | Yes      |
| [webcrypto-core](https://github.com/PeculiarVentures/webcrypto-core) | A input validation layer for WebCrypto polyfills <sup>1</sup>                                                                                                                                             | 25&#160;KB  | No       |

<sup>1 This library is compiled into webcrypto-liner.</sup>

`webcrypto-liner` will always try to use a native implementation of webcrypto, or a prefixed version of webcrypto, before it falls back to a Javascript implementation of a given algorithm. We have no control over the corresponding implementation and what it does, for example, it may not use `window.crypto.getRandomValues` even if it is available and the mechanism it uses to gather randomness may be both insecure and weak.

We have done no security review or take a position on the security of these third-party libraries. **YOU HAVE BEEN WARNED**.

To keep `webcrypto-liner` as small as possible (right now it is ~11kb without dependencies) it was designed to be modular, so if you do not need ECC support, do not include `elliptic` as a dependency and it will not be loaded.

If you do not load any of the dependencies that provide cryptographic implementations `webcrypto-liner` will work as an interoperability layer, very similar to [webcrypto-shim](https://github.com/vibornoff/webcrypto-shim).

`webcrypto-liner` supports the following algorithms and key lengths:

| Capability            | Details                                                                                                                                                                                                                                                                    |
| --------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Encryption/Decryption | RSA-OAEP, [DES-CBC](https://github.com/PeculiarVentures/webcrypto-docs/blob/master/DES_CBC.md)<sup>1</sup>, [DES-EDE3-CBC](https://github.com/PeculiarVentures/webcrypto-docs/blob/master/DES_EDE3_CBC.md)<sup>1</sup>, AES-ECB <sup>1</sup>, AES-CBC, AES-ECB and AES-GCM |
| Sign/Verify           | RSA-PSS, RSASSA_PKCS1-v1_5 and ECDSA                                                                                                                                                                                                                                       |
| Hash                  | SHA-1, and SHA-256, SHA-512                                                                                                                                                                                                                                                |
| Derive Key/Bits       | ECDH, PBKDF2                                                                                                                                                                                                                                                               |
| Keywrap               | AES-GCM, AES-CBC, AES-ECB <sup>1</sup>, [DES-CBC](https://github.com/PeculiarVentures/webcrypto-docs/blob/master/DES_CBC.md)<sup>1</sup>, [DES-EDE3-CBC](https://github.com/PeculiarVentures/webcrypto-docs/blob/master/DES_EDE3_CBC.md)<sup>1</sup>                       |
| ECC Curves            | P-256, P-384, P-521, and [K-256](https://github.com/PeculiarVentures/webcrypto-core/blob/master/spec/EC_K_256.md)<sup>2</sup> (secp256k1)                                                                                                                                  |
| RSA Key Lengths       | 1024, 2048, 3072, and 4096                                                                                                                                                                                                                                                 |
| AES Key Lengths       | 128, 192 and 256                                                                                                                                                                                                                                                           |

<sup>1</sup> Mechanism is not defined by the WebCrypto specifications. Use of mechanism in a safe way is hard, it was added for the purpose of enabling interoperability with an existing system. We recommend against its use unless needed for interoperability.

<sup>2</sup> K-256 (secp256k1) curve is not defined by the WebCrypto specifications.

You can see the `webcrypto-liner` in use in the [`pv-webcrypto-tests` page](https://peculiarventures.github.io/pv-webcrypto-tests/).

## Installation

```
npm install webcrypto-liner
```

The package ships these builds:

| File                                 | Format               | Target                |
| ------------------------------------ | -------------------- | --------------------- |
| `build/index.js`                     | CommonJS (`main`)    | ES2015                |
| `build/index.es.js`                  | ES module (`module`) | ES2015                |
| `build/webcrypto-liner.shim.js`      | Browser script       | ES5 (IE 11)           |
| `build/webcrypto-liner.shim.min.js`  | Browser script       | ES5 (IE 11), minified |
| `build/webcrypto-liner.shim.mjs`     | Browser script       | Chrome 60+            |
| `build/webcrypto-liner.shim.min.mjs` | Browser script       | Chrome 60+, minified  |

The browser scripts replace `self.crypto` with liner's `Crypto` and expose the API on the global `liner`. They expect `elliptic` and `asmCrypto` as globals when you need the algorithms those libraries provide. Despite the extension, the `.mjs` shims are classic scripts, not ES modules. The files are also available from jsDelivr, for example `https://cdn.jsdelivr.net/npm/webcrypto-liner@1/build/webcrypto-liner.shim.min.js`. The elliptic package on npm has no browser bundle; load it from elliptic's GitHub release through jsDelivr, as in the example below.

## Using

```html
<head>
  <!-- Crypto providers are optional -->
  <script src="https://cdn.jsdelivr.net/npm/@babel/polyfill@7.12.1/dist/polyfill.min.js"></script>
  <script src="https://cdn.jsdelivr.net/npm/asmcrypto.js@2.3.2/asmcrypto.all.es5.min.js"></script>
  <script src="https://cdn.jsdelivr.net/gh/indutny/elliptic@v6.6.1/dist/elliptic.min.js"></script>
  <!-- Crypto -->
  <script src="https://cdn.jsdelivr.net/npm/webcrypto-liner@1/build/webcrypto-liner.shim.min.js"></script>
</head>
<body>
  <script>
    crypto.subtle
      .generateKey({ name: "AES-GCM", length: 192 }, true, ["encrypt", "decrypt"])
      .then(function (key) {
        return crypto.subtle.encrypt(
          {
            name: "AES-GCM",
            iv: new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]),
            tagLength: 128,
          },
          key,
          new Uint8Array([1, 2, 3, 4, 5]),
        );
      })
      .then(function (enc) {
        console.log(new Uint8Array(enc));
      })
      .catch(function (err) {
        console.log(err.message); // Chrome throws: 192-bit AES keys are not supported
      });
  </script>
</body>
```

## Development

```
npm ci
npm run lint          # oxlint
npm run format:check  # oxfmt
npm run typecheck     # tsc --noEmit
npm test              # vitest
npm run build         # rollup: CommonJS, ES module and the four browser shims
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for the commit conventions and the release process.

## FAQ

- **Do I need to use a promise library?** - No, not if your browser supports promises.
- **Do I need to include asmcrypto.js?** No, not unless you want to use the algorithms it exposes.
- **Do I need to include elliptic.js?** No, not unless you want to use the algorithms it exposes.
- **How are random numbers generated?** We use two libraries for crypto operations in Javascript, [asymcrypto](https://github.com/vibornoff/asmcrypto.js/blob/bffc0674c7756dff16c69c5665b9eea2e0409736/src/random/globals.js#L4) and [ellipticjs](https://github.com/indutny/elliptic/blob/cbace4683a4a548dc0306ef36756151a20299cd5/dist/elliptic.js#L7464) both rely on [window.crypto.getRandomValues](http://caniuse.com/#feat=getrandomvalues) where available. `asymcrypto` also has a fallback mechanism where it generates its own random numbers if not present.
- **How big is the total package?** Right now, if you include all optional dependencies (minfied) the package is ~300 KB, if you include only ECC or only RSA support that is lowered to about 180 KB. Additionally you will see GZIP compression provide about 30% savings above and beyond that. If you use `webcrypto-liner` as just an interopability shim and do not use any of the optional third-party libraries it will be under 44 KB in size.
- **Will it work in Node?** No. It is compiles to pure Javascript but uses the `window` object so it wont work in Node at this time. With some minor changes it should also be able to work in Node also but you really should be using [node-webcrypto-ossl](https://github.com/PeculiarVentures/node-webcrypto-ossl) on Node instead.

## Related

- [@peculiar/webcrypto](https://github.com/PeculiarVentures/webcrypto)
- [node-webcrypto-p11](https://github.com/PeculiarVentures/node-webcrypto-p11)
- [node-webcrypto-ossl](https://github.com/PeculiarVentures/node-webcrypto-ossl)
- [pv-webcrypto-tests](https://peculiarventures.github.io/pv-webcrypto-tests)
- [webcrypto-core](https://peculiarventures.github.io/webcrypto-core)
- [WebCrypto Examples](https://github.com/diafygi/webcrypto-examples)

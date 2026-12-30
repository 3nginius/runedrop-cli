# RuneDrop protocol v1

This is the complete description of how RuneDrop protects a transfer, and of the keys of an
account. It is written so that a second implementation can be built from it alone;
`scripts/verify-vectors.mjs` is such an implementation, and it reproduces the files in
`crates/core/tests/vectors/` byte for byte.

The reference implementation is `crates/core`.

## Design in one paragraph

A transfer is protected by one random 32-byte secret that travels in the link, after the `#`, where
browsers keep it to themselves. Every key derives from that secret. Only symmetric cryptography is
used: AES-256-GCM, HKDF-SHA-512, SHA-256 and Argon2id. There is no RSA, no elliptic curve and no
lattice scheme anywhere in the path that protects files, so neither a quantum computer nor progress
against those public-key families affects stored transfers. Nothing is negotiated: every algorithm
and parameter is fixed by the version byte in the link.

## Notation

- `‖` is concatenation. Integers are big-endian.
- `base64url` is RFC 4648 §5 without padding.
- `KDF(ikm, label)` is HKDF-SHA-512 (RFC 5869) with no salt, 32 bytes of output, and
  `info = "runedrop/v1/" ‖ label ‖ 0x00 ‖ id`.
- `KDF(ikm, label, binding)` is the same with 16 other public bytes in the place of the
  transfer's id. Each label is used with one kind of binding only.
- `seal(key, nonce, aad, data)` is `nonce ‖ AES-256-GCM(key, nonce, aad, data)`: a 12-byte nonce,
  the ciphertext, and the 16-byte tag.

## Link

```
https://runedrop.app/d/<id>#<key>

id   16 random bytes                      → <id>  = base64url(id)            22 characters
S    32 random bytes, the link secret     → <key> = base64url(0x01 ‖ S)      44 characters
```

`0x01` is the protocol version. A client that meets another value must refuse the link; it must
not guess. The server receives `<id>` and never `<key>`.

## Keys

```
auth token = KDF(S, "auth")
```

Without a password:

```
content key = KDF(S, "content")
meta key    = KDF(S, "meta")
```

With a password:

```
salt           = first 16 bytes of KDF(S, "password-salt")
P              = Argon2id(password, salt)     version 0x13, 64 MiB, 3 passes, 1 lane, 32 bytes out
password proof = KDF(S ‖ P, "password-proof")
content key    = KDF(S ‖ P, "content+password")
meta key       = KDF(S ‖ P, "meta+password")
```

The password is UTF-8 after Unicode normalisation to NFKC. An empty password is an error, not
"no password".

The auth token never depends on the password, so a recipient can ask the server about a transfer
before knowing whether it has one.

A transfer with previews has one more key, made in the same two ways, from which each preview gets its
own ("Previews", below).

## What the server stores and checks

```
verifier(token) = SHA-256("runedrop/v1/verifier" ‖ 0x00 ‖ token)
```

The server stores `verifier(auth token)` and, for a protected transfer, `verifier(password proof)`.
It compares in constant time.

- It answers nothing about a transfer until the presented auth token matches.
- For a protected transfer it issues no download address, and does not hand out the sealed
  manifest, until the password proof matches as well.
- It never returns anything derived from key material before those checks. A sealed manifest is
  such a thing: whoever has it can test password guesses offline by trying to decrypt it. So there
  is nothing public to test guesses against.
- Wrong password proofs are counted per transfer. After five, the transfer locks for a minute,
  then doubles the wait with each further miss, up to a day. While it is locked every proof is
  refused, the right one included.

Consequences worth stating:

- A stolen database does not let anyone authenticate: a verifier is not a token.
- A stolen database cannot be used to guess passwords either: the Argon2id salt derives from `S`,
  which the server never had.
- Someone who holds the link can guess passwords only by asking the server, which rate-limits.
- Because exactly one auth token matches a stored verifier, and the content key derives from the
  same secret, a stored object has one valid decryption for whoever holds its link. This closes the
  AES-GCM weakness in which a crafted ciphertext decrypts to different files under different keys.
  Where links with keys of their own lead to one object, the property is each link's ("Sharing
  files" and "Saving a shared file", below).

**An id names one thing, once.** Everything a transfer's keys are made from is in its link: the
id and `S`. Whoever was given the link can therefore make every token and key a second transfer
under the same link would need. If the server let an id be used again after its transfer was
gone, that person could upload files of their own under it, and everybody else who opened the
link later would be handed those as the sender's, with nothing to tell them apart: they decrypt
and verify under the link's own keys. So the server remembers the id of every transfer and share
link that ended, the id alone, and refuses to make anything under it again (`409 exists`). The
check is in the database itself, for every way a record is written or removed. Ids that ended
before the service began to remember them (database layout 18) are not known to it.

## Content

The files of a transfer, in manifest order, form one byte stream. It is cut into chunks of
1 048 576 bytes; the last chunk holds the remainder. An empty stream is one empty chunk.

```
sealed chunk i = AES-256-GCM(key = content key, nonce = N(i, last), aad = empty, plaintext = chunk i)
N(i, last)     = i as 11 bytes ‖ (0x01 if this is the final chunk, else 0x00)
```

A sealed chunk is the ciphertext followed by the 16-byte tag. The stored object is the sealed
chunks, concatenated. A plaintext of `n` bytes is stored as `n + 16 × max(1, ⌈n / 1 048 576⌉)` bytes.

This is the STREAM construction. A chunk moved to another position, a missing chunk, a stream cut
short and anything appended after the end all fail authentication.

A reader must enforce the shape as well as the tags: every chunk before the last is exactly
1 048 592 bytes, and a final chunk with no plaintext is valid only at position 0.

**Rule: a position is sealed once.** Sealing two different plaintexts under the same key and nonce
breaks AES-GCM. A retry resends the bytes already produced. An upload that starts over is a new
transfer with a new secret.

The limit is 100 GiB of plaintext per transfer (102 400 chunks, 6400 parts). The service lets only
transfers kept on a paid plan use it; without a plan the limit is 5 GiB. Uploads of up to 50 GiB
send 8 sealed chunks per part (8 388 736 bytes), larger ones 16 (16 777 472 bytes), so all parts
but the last are the same size and no upload has more than 6400 of them, or 6401 where the files
are sealed apart (below): storage takes ten thousand at most. The size is the stored size's to decide (`part_size` in
`crates/core/src/stream.rs`), and the server names it when the upload begins.

### Files sealed apart

A transfer of several files whose sender lets others save them is sealed in a second way, so that
one of its files can be kept, and given on, without the others. Each file is a content stream of its
own, under a key of its own:

```
file key i = HKDF-SHA-512(content key), no salt, 32 bytes out,
             info = "runedrop/v1/file-content" ‖ 0x00 ‖ id ‖ i as 4 bytes
```

`i` is the file's position in the manifest, from 0. The stored object is the files' sealed streams
in that order, one after another, with nothing between them. In every file the chunks count from 0
and the last one is marked as last, and a file with no bytes is one sealed chunk of 16 bytes. So
file `i` begins at the sum of the stored sizes of the files before it, and is stored exactly as
it would be in an object of its own.

The content key seals nothing in such a transfer: it only makes the file keys. A file key does not
lead back to it, nor to another file's key. The manifest says which of the two ways was used (`v`,
below), so a content key is never used both ways.

An upload is cut into parts by the stored size, as always, and a part may now end inside a chunk. The
rule above still holds: such a chunk is sealed once, and its bytes are divided between the two parts.

The stored size of such a transfer is the sum of its files' stored sizes: up to 16 bytes more for each
file after the first than that of one stream. The server is told when the transfer is made that it is
sealed this way (its list check, "Saving a shared file", below). Of the stored size it then asks only
that it is at least 32 bytes, and at most that of the largest single stream and 16 bytes for each of 999
files more. The limit on what a transfer may hold stays one on the files' own bytes.

## Manifest

The manifest lists the files. It is JSON:

```json
{"v":1,"files":[{"name":"notes.txt","size":5,"type":"text/plain","sha256":"…","modified":1765350000000}]}
```

- `name`: a file name, or a relative path with `/` between folders.
- `size`: bytes. The sizes add up to the length of the content stream.
- `type`: optional media type. Informational; never act on it.
- `sha256`: base64url SHA-256 of the file's plaintext.
- `modified`: optional, milliseconds since 1970.

It is sealed as:

```
plaintext = length of JSON as 4 bytes ‖ JSON ‖ zero bytes up to a multiple of 256
sealed    = nonce ‖ AES-256-GCM(key = meta key, nonce, aad = "runedrop/v1/manifest" ‖ 0x00 ‖ id, plaintext)
```

`nonce` is 12 fresh random bytes. The padding hides small differences in the number of files and
the length of their names. The server stores the sealed manifest and cannot read it; at most
512 KiB.

A manifest comes from whoever made the link, so the reader validates it after decrypting and
refuses the transfer if any rule is broken:

- version 1 or 2; between 1 and 1000 files; total size at most 100 GiB;
- every path at most 1024 bytes, 16 levels, 255 bytes per segment;
- no empty segment, no `.` or `..`, no `\` or `:`, no control characters, no bidirectional
  override characters;
- no two names equal when compared without case;
- media types are printable ASCII; fingerprints decode to 32 bytes;
- `preview` stands on no file where a content key is in the manifest, and `preview_key` only where
  the file's is, and decodes to 32 bytes ("Previews", below).

Unknown JSON fields are ignored. That is what lets a reader from before there were previews open a
link that has them.

**Version 2** is the manifest of a transfer whose files are sealed apart ("Files sealed apart", above),
and is the same in everything else:

```json
{"v":2,"files":[{"name":"a.txt","size":5,"sha256":"…"},{"name":"b.txt","size":9,"sha256":"…"}]}
```

It lists at least two files and carries no `key`, neither beside the list nor on a file. It is the
manifest of a transfer only: a share link and a file of My files have version 1. A reader goes by `v`
alone. It refuses a manifest that breaks these rules, and an object whose stored size is not the sum of
its files' stored sizes, and it reads and checks the one chunk of a file with no bytes.

A reader from before version 2 refuses all of them, before it asks for a download address, so nothing is
counted and nothing is read wrongly. What it says of them is misleading, though: that the link is damaged.
So a reader that knows version 2 says so with every request, in the header `RuneDrop-Reader: 2`. To
one that does not, the server refuses the list of a transfer sealed apart, and the address of a file
that lies inside another object ("Several files of one transfer", below), with `newer-reader-needed`
and before anything is counted.

## Accounts

An account is a convenience: it remembers the links its owner made and the downloads they took,
on every device they log in from. An account with a password, or with a recovery code turned
on, follows the same rule as a transfer: the server stores what it needs to recognise the
owner and cannot read what it keeps for them. There is one exception, and it is stated here
and on the site wherever the rule is: an account without a password and without a recovery
code, whose vault key the service keeps so that the account opens wherever its owner signs in
("The copy the service keeps", below). Its owner ends the exception by turning a recovery code
on.

```
A     16 random bytes, the account id (public)     made by the browser at sign-up
salt  16 bytes (public)                            at sign-up the one the server hands out for the address; random and new whenever the password changes
V     32 random bytes, the vault key               made by the browser at sign-up
R     32 random bytes, the recovery code           made by the browser when the owner turns one on, shown once
S     32 random bytes, the installation's secret   made once by the operator; in the server's settings, never in the database
```

From the password:

```
P            = Argon2id(password, salt)     the same parameters and normalisation as for a transfer
login proof  = KDF(P, "account-login", salt)
password key = KDF(P, "account-password-key", salt)
```

From the recovery code:

```
recovery key = KDF(R, "account-recovery-key", A)
```

From the installation's secret, on the server and nowhere else:

```
kept key     = KDF(S, "account-kept-key", A)
```

The vault key is stored on the server wrapped, once for each way in that the account has:

```
seal(password key, nonce, "runedrop/v1/vault-key" ‖ 0x00 ‖ 0x01 ‖ A, V)     60 bytes
seal(recovery key, nonce, "runedrop/v1/vault-key" ‖ 0x00 ‖ 0x02 ‖ A, V)     60 bytes
seal(kept key,     nonce, "runedrop/v1/vault-key" ‖ 0x00 ‖ 0x03 ‖ A, V)     60 bytes
```

Each nonce is 12 fresh random bytes. The byte `0x01`, `0x02` or `0x03` says which secret a
copy is for, so one cannot be passed off as another. The first copy exists while the account
has a password, the second while a recovery code is turned on. The first two are made in the
browser, under keys the server never has. The third is made by the server, from a `V` the
browser hands it, and only for an account that has neither a password nor a recovery code:
the database refuses the third copy beside either of the others (see "Without a password").

**Signing up.** The server answers a request for an address's salt whether or not the address
has an account (for one without, with a value made from the address under a key of the
server's). The browser signs up with exactly that salt, so the answer is the same the moment
before and the moment after the account exists, and asking tells nobody that someone signed up.
A salt is public and needs to be nothing but different from one address to the next.

**Logging in.** The browser asks for the salt of an email address, derives the login proof and
sends it. The server stores only the verifier of the proof (the same function as for a
transfer's tokens) and compares. It then returns `A` and the wrapped vault key, which the browser
unwraps with the password key. The password and the password key never leave the browser, and
the login proof says nothing about the password key. Someone who steals the server's records
can test guesses of a password, at the cost of one Argon2id run per guess; that is the limit of
any password, and the reason the vault can be given a second way in that is not one.

An account can also ask for a code mailed to its address when the password is entered in a
browser it does not trust; until the code is entered the server hands out neither a session nor
the wrapped vault key. The code proves the mailbox and nothing more: it takes no part in
protecting the vault, so it does nothing against someone who holds the server's records, and
keeps out someone who only has the password.

An account that a Google account may sign in to can ask for a code from an authenticator app
instead, in a browser it does not trust: after Google, and after the password if it has one. A
new password by mail takes the code as well. Where codes by mail are on too, only the app is
asked. The codes are those of RFC 6238 (HMAC-SHA-1, six digits, steps of 30 seconds) over a
secret `T` of 20 random bytes that the server makes and shows once, for the app, along with 8
backup codes that each work once in its place. The server keeps `T` sealed under a key of its
own, and the backup codes only as keyed hashes:

```
authenticator key = KDF(S, "account-authenticator-key", A)
seal(authenticator key, nonce, "runedrop/v1/authenticator-secret" ‖ 0x00 ‖ A, T)     48 bytes
```

The code proves that whoever signs in has the app, or a backup code, besides the Google account
or the password, and nothing more. It takes no part in protecting the vault: `V` is wrapped as
it was, and nothing about it is made from `T`. So it does nothing against someone who holds the
server's records and `S`, who can make the codes as well; for an account whose key the service
keeps, it is one more thing a sign-in takes before `V` is handed over. An installation without
`S` offers no app.

**The recovery code.** It is the owner's to turn on, in the account page, and off again. With
the vault open and the password proven once more, the browser makes `R`, wraps `V` with its key
and has the server store that copy. Making a new code replaces the copy the same way, and the old
code opens nothing from then on. Turning the code off deletes the copy. In all three the vault,
its key, its name and its items stay as they are. An account without a password has none to
prove, and proves instead that the person has just signed in: the server accepts the change
only from a session that began in the last ten minutes. Deleting such an account takes the
same, and so does starting its vault over.

As text the code is base32 (RFC 4648: `A`–`Z`, `2`–`7`) without padding, 52 characters in
thirteen groups of four separated by `-`. The last character carries four spare bits, which
must be zero. Reading it back ignores case, spaces and hyphens, and takes `0` for `O` and `1`
for `I`. It is 256 bits of randomness, so nothing slow stands in front of it.

**Without a password.** An account opened through an outside sign-in (Google) has no password
and no salt. The outside sign-in proves who is logging in; it never takes part in protecting the
vault, and Google is given neither `V` nor anything made from it. The browser makes `A` and `V`
after Google has said who is there. The sign-in exchange itself is outside this document.

Such an account has nothing to type that would bring `V` back. So `V` is kept for it, in one
of three places, and its owner chooses which.

**The copy the service keeps.** This is how such an account starts out. The browser sends `V`
with `A` when the account is made, and the server stores it wrapped under the kept key, the
third copy above. A browser that is signed in to the account asks for `V`
(`POST /api/account/vault/key`) and is given it. The account therefore opens wherever its owner
signs in, and nothing is asked. What this costs is said plainly, here and on the
site's privacy page:

- **The service could open the vault.** Whoever has the database and `S` can unwrap `V`, read
  the links in the vault, and through each link open the files of that transfer for as long as
  they exist. The operator has both. The service has no function that does this: no command and
  no page of the operator's shows a key or what a vault holds, and the server unwraps `V` only
  to answer the account's own session. Nothing cryptographic stands in the way, and that is the
  difference from every other kind of account.
- **`S` has one more use.** The key of a link that somebody reports is sent to the service and
  kept as `seal(KDF(S, "reported-link-key"), nonce, "runedrop/v1/reported-link", s)`, with `s` what
  follows `#`, until the report is dealt with. It opens that one transfer and has nothing to do
  with any vault.
- **`V` travels.** It goes from the browser to the server when the account is made and back
  whenever a browser opens the account, inside TLS, which Cloudflare ends before the server
  does. The server has it in memory for the length of that request, never writes it unwrapped
  and never logs it.
- **Signing in is enough.** Whoever can sign in to the account opens its vault: through
  Google, or by a code mailed to the account's address ("Changing or resetting the password"),
  with a code from its authenticator app as well where it has one turned on.
- **`S` is not in the database.** It is in the server's settings and in no backup of the
  database, so a copy of the database alone opens no vault. If `S` is lost, the copies cannot
  be opened by anyone, and such an account is one whose key is in no browser (below).

The copy is bound to the account by `A` in the kept key and in the associated data. That it is
the key of the vault the account has now is kept by the database: every statement that gives
the account another vault replaces or deletes the copy with it.

An installation without `S` keeps no key. Its accounts without a password are made and stay as
described under "A key in the browser only".

**Sealing the account: a recovery code.** Turning a recovery code on stores the copy wrapped by
`R` and deletes the service's copy, in one statement. From then on the server has only what
`R` opens, as for any account with a recovery code. The vault opens with the code, and in a
browser its owner lets remember the key (below). Two limits are stated with it:

- `V` is not replaced. The service had it until that moment, and a copy of the database made
  before then still holds the wrapped copy until that backup has aged out.
- So sealing protects against whoever comes to the server afterwards, and against an operator
  who kept nothing. It does not take `V` back from someone who already unwrapped it.

Turning the code off again, where the installation keeps keys, is the reverse and also one
statement (`POST /api/account/vault/entrust`): the browser hands `V` over, the server stores
its own copy and deletes the one wrapped by `R`. The page says so beside the button. A
recovery code and a copy kept by the service never exist together.

**A key in the browser only.** An account has `V` nowhere on the server when it was made
before the service kept keys, when the installation has no `S`, or when the operator turned its
recovery code off at its owner's request. The browser then keeps `V` itself, one entry for each
account:

```
localStorage["runedrop.device." ‖ A as text] = {"id": A, "vault": the vault's name, "vaultKey": V}
```

- **While no recovery code is on and the service keeps no copy,** the key is kept without
  asking, and logging out leaves it where it is: it is the only key there is. A browser that
  cannot store it (private browsing, storage switched off) holds it per tab as for every
  account, and the page says that it will be lost.
- **With a recovery code on,** keeping it is the person's choice ("Remember this device").
  On the screen that asks for the code the box is ticked unless they untick it. The browser
  in which the code was turned on goes on keeping what it kept until then: the key, if it had
  the only one, and nothing, if the service kept it. Logging out removes it.
- **While the service keeps the copy,** nothing of the key is stored in the browser, and an
  entry from before is removed when the account is next opened there.

Only for an account without a password, only on the account page, and only under the account
and the vault it was the key of: an entry whose vault is no longer the account's is removed when
the account is next opened in that browser. Deleting the account removes it, as does giving the
account a password. It is `V` in the clear, in that browser's storage for this site, so anyone
who can read that browser's storage can open the vault. An entry from before, under
`localStorage["runedrop.device"]`, is moved to its account's place when the page first looks.

From a browser that has the key, the owner of such an account can leave it with the service
(`POST /api/account/vault/entrust`), where the installation keeps keys. It is done when they
press the button that says so and never otherwise. The server takes it only from a session
that began in the last ten minutes, only if the key opens an item the vault holds, and tells
the account's address by mail.

**What a browser notes about a kept key.** A browser in which such an account was opened notes
that it is signed in there, and nothing else:

```
localStorage["runedrop.signed-in"] = A as text
```

The page that sends files reads the note, and only if it is there asks the server who is
signed in and for `V`, so that a link made in a new tab is saved to the account. A browser
without the note asks the server nothing about accounts, and the page that downloads never
asks. Logging out removes the note, and so does finding that it no longer holds.

What those two pages offer (an account to a visitor, a plan to an account without one) they
read from a second note, which the account page writes when it learns the plan, for any
account, and logging out removes: `localStorage["runedrop.member"]`, one of `paid`,
`free` or `member`. It names no account and is never sent.

When the owner puts off what My files suggests to keep it safer (an authenticator app, to an
account that signs in with Google; codes at sign-in, to another account with a password), a
third note keeps it from being suggested again in that browser:
`localStorage["runedrop.not-now"]`, the account's id and the names of what was put off,
`sign-in-code` or `authenticator`. It is with the Drive's own host, which logging out on the site
does not reach: the Drive removes it when it finds that nobody is signed in any more, or somebody
else, within a minute if it is open, locked or not, and otherwise when it is next opened. It is
never sent.

A tab that leaves for Google so that its owner signs in again before setting up an authenticator
app notes which part of the account page to open on the way back:
`sessionStorage["runedrop.after-google"]`, the one word `authenticator`. The page reads it once
when it loads and removes it, however the visit ended. It names no account and is never sent.

**A browser without the key.** A browser that is signed in to an account without a password,
where the service keeps no copy and no recovery code would bring the key, cannot open the vault
and neither can anyone else who does not hold the first browser. Nothing is asked of it. The
page shows who is signed in and what the server knows of the account (its plan), says where
what the account remembers is, and seals nothing into the vault: a link made in that browser
is not kept by the account. Leaving the key with the service from the browser that has it, or
turning a recovery code on there and entering it here, is what brings the vault to this one.

Where the service does keep the copy and only did not answer, the page says that, offers to
ask again, and does not offer to start over: nothing is lost.

**Starting over.** Such a browser can also have the vault started over, when its owner says so
there and never otherwise: the server gives the account a
new name for an empty vault, deletes the items of the old one and the recovery copy if there
was one, and the browser makes a new `V`. Where the installation keeps keys the browser sends
the new `V` along and the server keeps it, as for a new account; elsewhere the browser keeps
it. Every other browser's key is for the vault that is gone and opens nothing. The files that
were sent are not touched. An account with a password starts over through a reset of the
password, below.

**The vault's name.** The server names the vault an account has: 16 random bytes, made by the
server when the account is made and again whenever its vault is started over, and at no other
time. A new password, a recovery code turned on, replaced or turned off, and a key left with
the service leave it as it is.
A browser keeps the name next to the key it opened and sends it along with whatever it stores;
the server refuses what was made for a vault the account no longer has. The name says nothing
about `V` or `R`. (An account made while every account had a recovery code keeps the name it had
then, the first 16 bytes of `SHA-256("runedrop/v1/vault-mark" ‖ 0x00 ‖ A ‖ the copy of V wrapped
by R)`, so that a browser which kept its key still knows it.)

**Changing or resetting the password.** A change makes a new salt, a new login proof and a new
password key, and wraps `V` again. A reset by email does the same for the login, and can wrap
`V` again only if the browser can get at `V`: through the recovery code, if one is on and the
owner has it, because it is the browser that keeps the key of an account without a password,
or because the service keeps the key of such an account and hands it over. Otherwise the old
vault cannot be opened by anyone, and the account starts over: a new
`V` under a new name for the same account id `A`, with no recovery code, and the server deletes
the items sealed under the old key. The page says so before the password is set, and asks
nothing it does not need: the emailed code is entered first, and only then does the browser
learn whether the account has a recovery code. For an account with a password or a recovery
code the emailed code is no part of any key. It only
makes the server say which vault the account has, hand over the copy of `V` wrapped by `R` if
there is one, which is useless without `R`, and accept the new login proof.

For an account whose key the service keeps, the emailed code is a way to sign in, and signing
in is what opens such an account: the server answers the code with `V` itself. Whoever reads
the mail of the account's address can therefore open its vault, as whoever signs in through
Google can. Setting the password ends that: the browser wraps `V` under the password key, and
the server deletes its own copy in the statement that stores the new one. An account with a
password has no copy kept by the service, whichever way it came by the password.

### Vault items

```
item key    = KDF(V, "vault-item", A)
id key      = KDF(V, "vault-item-id", A)
item id     = the first 16 bytes of KDF(id key, "vault-item-name", name)     for a thing with a public name
            = the first 16 bytes of KDF(id key, "vault-item-place", place)   for a place of the account's own
padded      = length (4 bytes) ‖ data ‖ zero bytes up to a multiple of 256
sealed item = seal(item key, nonce, "runedrop/v1/vault-item" ‖ 0x00 ‖ A ‖ item id, padded)
```

An item id is 16 bytes; the nonce is 12 fresh random bytes, new each time an item is saved.
`data` is at most 16 KiB. What an item holds (a link and its key, the fingerprint of a
downloaded file) is the browser's business; the server is given bytes whose size is rounded up
and whose kind it cannot tell. An item is bound to its account and to its own id, so the server
cannot put one in another's place.

**Where an item is stored.** An item about something that has a public name of its own, such as
a transfer's id (16 bytes), is stored under the id made from that name as above. The same thing
always lands in the same place, so saving it again replaces it, and only the holder of `V` can
tell which place that is. The server sees every item id next to the account it belongs to and
sees every transfer id when the transfer is made; were the two equal, its records would say
which account made which transfer, which the rest of the design goes out of its way to avoid.
(One kind of transfer is the stated exception: a transfer kept on a paid plan is made by the
account and recorded as the account's, because it is counted against the plan. See "Transfers
that are kept" below.)

An item that is one of the account's own fixed places, such as one part of a list it keeps, is
stored under the id made from the place's 16 bytes, under a label of its own. A public name is
picked by whoever made the thing it names (a transfer's id by its sender). With the two labels
apart, no choice of name puts an item where a place is, or the other way round.

Every item stored so far is one or the other, and the browser refuses to store one that does
not say where it belongs. An item about nothing with a name or a place would get 16 random
bytes.

**What an item holds.** `data` is UTF-8 JSON with a version `v` and a `kind`. Three kinds exist
so far. The first is a transfer its sender wants to find again:

```
{"v": 1, "kind": "sent",
 "id": "<transfer id>", "key": "<the part of the link after #>", "owner": "<owner token>",
 "created": <seconds since 1970>, "expires": <seconds since 1970>,
 "names": ["<the first three file names>"], "count": <files>, "bytes": <plaintext bytes>,
 "password": <true if the transfer has one>,
 "kept": <true if the transfer is kept on a plan; otherwise left out>,
 "idle": <true if the transfer lasts while it is downloaded; otherwise left out>,
 "set": "<one fingerprint for all the files together, base64url>"}
```

It is stored under the item id made from the transfer's id. `id` and `key` together are the
link, and `owner` is the right to delete the transfer: this is the one place outside the
sender's own screen where a link's key is written down, and it is written sealed. The
transfer's password, if it has one, is not kept.

`set` lets the sender be told, before anything is uploaded, that the account still has a
working link to exactly the files chosen. It is

```
SHA-256( "runedrop/files/1" || 0x00 || entry(1) || entry(2) || ... )
entry = size as 8 bytes, big-endian || the file's SHA-256 (32 bytes)
```

over the transfer's files, the entries sorted by fingerprint and then by size. Names, types,
dates and the order the files were picked in play no part: the same files are the same set. The
fingerprints are the ones the manifest carries. `set` exists only inside the sealed item, so the
server never holds it, and items made before it was kept have none. A browser reads the chosen
files to compare only when the account remembers a transfer of as many files and as many bytes
whose link has ten minutes or more to run (or lasts while it is downloaded), and offers the link only after the server has
answered that it still opens (asked as any holder of the link would ask, without the session
cookie).

A reader ignores items whose `kind` or `v` it does not know and never shows an item that does
not open. It also leaves out a sent transfer that is not stored where its `id` puts it, one whose
fields are not of the shape above, and a second item about a transfer it has already listed:
what the vault holds was sealed by a page of ours, and is still checked like anything that
arrives from outside. A sent transfer is dropped from the vault once it has expired, judged by
the server's clock.

**Transfers that last while they are downloaded.** For one with `"idle": true`, `expires` is
only the end it had when it was made: each download moves it, to ten days later or, where the
bot guard is on, to what the download gave it (the answer to `unlock`), and only the server sees
downloads. A page that lists the account's links asks the server where the ends are
now (`POST /api/transfers/ends`, with each owner token and without the session), shows those,
and drops an item only once the server no longer lists its transfer. Without an answer nothing
is dropped, and the page says how such a link ends instead of when.

**Transfers that are kept.** An account on a paid plan can make a transfer that does not expire.
Nothing about its keys, its content or its manifest differs from any other transfer; what
differs is on the server, which stores it apart from the transfers that expire, records which
account keeps it, and counts its size and its downloads against that account's plan. Its item
in the vault has `"kept": true`, and its `expires` is 16725225600 (the year 2500): a page from
before there were plans reads that as a link that works for a very long time, shows it, and
does not drop it. A page that knows of plans drops such an item when the server, asked after
the vault was read, no longer lists the transfer among those the account keeps.

The other two kinds keep the list of files the account's browsers have downloaded, so that a
person is told before fetching the same file twice. One is a part of the list, the other the
note that the list was forgotten:

```
{"v": 1, "kind": "had", "part": <0 to 15>,
 "files": {"<SHA-256 of a file, base64url>": <when it was last downloaded, seconds since 1970>}}

{"v": 1, "kind": "forgot", "cleared": <seconds since 1970>}
```

A file is listed in the part that the first four bits of its fingerprint name, and a part holds
256 files at most. Part `n` is stored in the place `"downloads"` in ASCII, zero-filled to 15
bytes, then the byte `n`; the note is stored in the place that ends in the byte 255. The list
holds fingerprints and dates and nothing else: no names, no links, not which transfer a file
came in. Files under 64 KiB are not listed, and the list holds 2000 at most, the newest.

Every time in the list is by the server's clock, which a browser learns when it opens a
transfer (`now` in the answer) and when it lists the vault. A browser's own clock is not asked,
so one that is wrong cannot muddle a list shared between devices. A time later than the
server's clock says it is now (five minutes are allowed for) is taken for that moment. Times
are whole seconds, and a download page counts on from the second the server named, rounding
down, so the time it notes is never later than the server's own and at most two seconds
behind it.

The note is how forgetting reaches every browser. A reader drops every file downloaded at or
before `cleared`, also from a part that still lists it, and a browser drops such files from its
own list when it next opens the vault. So a browser that has yet to hear of the forgetting does
not bring the files back, and neither does a part that another browser stores at the same
moment: the note is in a place of its own, which only a forgetting writes. Nothing fetched
before a forgetting outlives it; a file fetched within two seconds after one may go with it. It is written first
and the parts are removed after it; it names a moment at or after every time the list holds,
and never an earlier one than the note before it.

A browser keeps its own list in its own storage. The two are brought together when the vault
is opened on the account screen, and at no other time: every file either knows, at the later
of its times, without what the account forgot. Only parts that differ are stored, and empty
ones removed. A download page reads the browser's list and speaks to nobody about any account,
and nothing done on it changes what the account holds: its button that wipes the list wipes the
browser's, and the account's is forgotten on the account screen, where the vault is open. What
the account's list holds beyond what was downloaded in a browser is kept there apart; it is
removed on logging out, and by itself thirty days after the two were last brought together.

A reader of these two kinds leaves out a part that is not stored in its place, a second item
for a part it has read, a file listed in a part its fingerprint does not name, and whatever is
not a fingerprint or not a time.

**Where the vault key is while signed in.** The worker that derived or unwrapped `V` hands it to
the page, which keeps it in the tab's session storage, with the vault's name and the time a page
last had it in use, and nowhere else. It stays there no longer than it is used:

- logging out removes it, in every tab of the browser at once;
- leaving the site or closing the tab removes it;
- following a link from one page of the site to another hands it on, so that a file sent after
  logging in can be remembered: the page being left marks the key with the time, and the next
  page takes it up. Every page of the site does. A key not taken up within a minute is of no
  further use, so a tab that went somewhere else after all does not keep it. The Drive is on a
  host of its own, whose pages cannot read this storage: a link there, or back, is a link
  within the site all the same, and the key is given to the page that arrives another way
  ("Between the two halves", below);
- reloading the page hands it on in the same way, to the page that comes back, unless the
  account has *lock on reload* turned on (`POST /api/account/settings`). That is the owner's
  choice, off unless turned on; with it on, a reload removes the key as closing the tab does.
  The key carries the setting from page to page, and every page that asks who is signed in
  learns it afresh. A page being left often cannot tell a reload from going elsewhere: browsers
  say nothing to it of the reload button, of an address typed in or of the tab closing. Then no
  copy of the key stays in the tab. The key waits with the server, sealed under a key of the
  tab's own, and the next page is given it only if the browser says
  (`PerformanceNavigationTiming.type`) that it was itself reloaded ("The way back", below). So
  an address typed in finds no key. A browser that reopens a closed tab within that minute may
  count it as reloaded. Where the server keeps nothing for the tab (it refused, or could not be
  reached), the key is handed on in the tab's storage *for a reload only*, as it was before
  there were two hosts: the next page takes it up only if it was reloaded, and removes it
  otherwise;
- a page takes up only a key that the page before it handed on, or one it is given itself (by
  the password, the recovery code or the service). A key that a page finds in the tab's storage
  without having been handed it is removed unread: a browser can put back a copy of that storage
  from before the key was removed (Firefox does when a tab comes back from another site to a
  page sent with `Cross-Origin-Opener-Policy`, as every page of the site is), and a tab the
  browser brings back after a crash has its session storage too. A page the browser shows again
  from its cache is held to the same rule;
- a page can sleep for hours in a frozen tab. So the key also runs out on its own, 30 minutes
  after a page of the site last had it in use, and a page that wakes to find it gone locks what
  it shows.

A page cannot always tell where its tab is going. It knows of a click on a link to the site,
and browsers that announce navigations say the rest; where neither speaks (an address typed in,
a bookmark), the key is given up, unless what comes next is the same page reloaded (above).

Handing the key on over a reload adds little to what the tab already holds: the key is in the
tab's session storage the whole time a page of the site is open, for any script of the origin to
read. What locking on reload gives is a way to lock the vault without closing the tab, and a
tab that never stays open across a reload for those who would rather type their password again.

Another tab of the same browser is signed in (the session is a cookie) but has to be given the
password, or the recovery code if one is on, before it can read the vault. So does a tab whose
key is for a vault the account no longer has. (For an account without a password, the key the
service keeps, or the one the browser keeps, opens the vault in a new tab without anything
being typed. A key the service keeps is held by the tab under the same rules, and asked for
again when a page needs it again.) The password itself, the password key and the login proof
never leave the worker.

### Between the two halves

The site has two halves, each on a host of its own: the Drive (My files) at
`drive.runedrop.app`, and everything else at `runedrop.app`: the home page, the pages of a
link, the account. To a browser they are two origins of one site. A page of the one cannot read
what the other keeps in the browser, and cannot call what the other may call, except where the
server says so. The Drive shows files that other people made; what went wrong in showing one
would be held by that line.

**The session** stays what it was: a cookie of the site's host alone, sent to `/api/account/`
there and to no other host. No host under the site's name receives it or can use it, the
Drive's included. The Drive's pages send their account requests to the site's host, and the
browser sends the cookie along because both are one site; the server lets that one origin in,
on the paths the Drive needs and on no others. A password typed on the Drive opens the vault
of the account that is signed in and signs in nobody else, and nothing there logs anybody out.

**The vault key** is held by a tab in its storage for the origin it was given on ("Where the
vault key is while signed in", above), so it does not follow the tab across. Putting it
anywhere both origins read (a cookie for the whole domain) would hand it to every host under
the name. It is handed over instead, once for each crossing, by the page that is left:

```
H                 32 random bytes, made by the page for this one crossing
handover token  = KDF(H, "handover-auth", sixteen zero bytes)     sent to the server, which keeps its verifier
handover key    = KDF(H, "handover-key", A)
sealed          = seal(handover key, nonce, "runedrop/v1/handover" ‖ 0x00 ‖ A ‖ vault, V)     60 bytes
```

`nonce` is 12 fresh random bytes, `A` the account and `vault` the name of its vault, 16 bytes
each. The token is bound to nothing: the page that arrives has to show it before it knows whose
key is coming.

1. The page that is left sends the token and `sealed` to the server
   (`POST /api/account/handover`), with the session. The server keeps them in memory, for that
   session, for 60 seconds.
2. It sends the tab on, to an address with `H` in the part behind `#`. Browsers send that part
   to no server, and the pages of both halves ask for no referrer to be sent.
3. The page that arrives takes that part out of its address before it does anything else, so
   that nothing that runs later finds it, and neither the Back button nor a bookmark leads to
   it. (A browser's list of visited pages may have noted the address as it arrived. That is one
   reason why it must be worth nothing afterwards.) The page derives the token and asks for
   what waits under it (`POST /api/account/handover/take`). The server hands it out once, to
   the session that left it, and says whose key it is as the session has it: `A`, the address,
   and the vault the account has now.
4. The page derives the handover key with the `A` it was told, opens `sealed` against the `A`
   and the vault it was told, and holds `V` for that account as if it had been typed in. Bytes
   sealed for another account or another vault do not open.

The server never has `H`, so it cannot open what it keeps, and what it keeps is gone after a
minute, after one taking, and when the session ends. The address is worth nothing to whoever
sees it later: what it named was handed out already, or its minute is over, and it was only
ever for the browser whose session left it. Should the server restart in that minute, or the
handover fail in any other way, the tab arrives without a key and the page asks for the
password, as it does in a tab that was opened by hand.

**What an address carries**, behind the `#`:

```
#~<language>.<secret>.<rest>
```

- `<language>` is the language the reader chose on the site (`de`, `zh-hans`), or empty. It
  goes to the Drive, which has no menu of its own and takes the site's choice each time, also
  that there is none.
- `<secret>` is `H` as 43 characters of base64url, or empty when nothing goes along. Three
  signs can stand in its place: `?`, `!` and `*` (below).
- `<rest>` is where the tab is going. To the Drive it is a place there (`trash`, `files/<id>`):
  a name of up to 32 letters, digits, `-` and `_`, and under it one more of up to 64; anything
  else is dropped. To the site it is the path of the page, with what follows it
  (`/account/#plans`).

A tab from the Drive arrives at one page of the site, `/enter/`, which holds nothing, takes
what the tab brought and goes on at once. It goes on only to a page of its own origin: `<rest>`
is read by the browser's own rules for addresses, has to begin with one slash and stay on the
origin, and its path has to be made of plain names (letters, digits, `.`, `-`, `_`) with one
slash between them, nothing encoded. Never to `/enter/` itself, and never under `/api/`: a tab
sent there from a page of the site would bring the session along, which a tab sent there from
another site does not. Anything else leads to the home page. What is followed is the address
the browser made of `<rest>`, never the text as it came.

**Which clicks.** A plain click on a link to the other half takes the key along. A link opened
in a new tab or window, by the middle button or with a key held down, takes nothing: that tab
has no key, like any tab opened by hand. The page waits three seconds for the server to take
the handover, and then sends the tab on without it. No copy of the key stays behind in the
tab's storage for the half that was left: no page of the other half could take it away again,
not when the account is logged out there and not when a reload there is to lock the vault.

**The way back.** The Back and Forward buttons take a tab from one half to the other with no
page that could hand anything over: the page that is left is not told where the tab goes, and
cannot tell that step from the reload button, from an address typed in or from the tab
closing. So a tab has a key of its own, and under it the vault key waits with the server:

```
T               32 random bytes, made by a page of the tab and kept in the tab's storage
tab name      = KDF(T, "tab-auth", sixteen zero bytes)     sent to the server, which keeps its verifier
tab key       = KDF(T, "tab-key", A)
stays         = seal(tab key, nonce, "runedrop/v1/tab" ‖ 0x00 ‖ A ‖ vault, V)     60 bytes
T on its way  = seal(KDF(H, "handover-tab-key", A), nonce, "runedrop/v1/handover-tab" ‖ 0x00 ‖ A ‖ vault, T)
```

`T` goes to the other half with a handover and in no other way, sealed under the handover's
secret like the vault key (`tab_key`), and lies in the tab's storage on both halves from then
on. It opens nothing by itself, and the server never has it. A page that holds no vault key
sends `T` alone, sealed with sixteen zero bytes in the place of `A` and of the vault, if
somebody is signed in as far as the page knows: the password may be typed on the half the tab
is going to, and is to serve the tab on both. A visitor's click asks the server nothing.

The page that holds `V` leaves `stays` with the server under the tab's name: with a handover,
or by itself (`POST /api/account/handover/keep`) when it was given the key or finds that
nothing waits. A key that was typed in is always left anew, whatever waits under the name.
And the page says that it holds the key (`here`), with the question it asks every minute
anyway (`POST /api/account/session`, `tab` and `sign`): at once when it takes a key up, by
whatever way, every minute from then on, and when it wakes after its tab or its computer
slept. No page says so that holds no key, but for one of the site that minds it for the Drive
(below). The server keeps `stays` in memory, for that
session, account and vault, and gives it back only

- to that session, for that account and vault;
- to a page of the half the tab was *not* last on: one shown for the Back or Forward button
  (`back`), or one that a link brought from a page which held no key (`across`), the second
  only while no page said that it was being left. Or to a page that was loaded again (`again`)
  on the half the tab is on, within a minute of the page before it saying that it was being
  left (`left`);
- to a page of the other half only while the last proof that a page held the key is no older
  than three minutes: its `here`, or its `left`. An open page gives one every minute, so
  three minutes without any mean a tab that sleeps, or one that was closed and whose last
  word was lost;
- while a page said `here` no more than 30 minutes ago, and, once a page said that it was
  being left, for one minute after that.

A page of the same half that the Back button shows is given nothing: it comes back from
another site or from a closed tab, and is locked as it always was. If its half was left
within the last minute, its question also removes what waited: the tab was elsewhere, and
neither its reload nor a link from it to the other half finds anything.

What waits is either minded by a page or on its way to one. A key that a handover leaves for
the page the tab is going to, and a key that was given to a page which asked for it, is on its
way: it waits one minute for a page of that half to say `here`, and the half hour begins only
then. So a page that never arrives or cannot take the handover leaves nothing behind once that
minute is over; within it, the Back button takes the tab back to its key. While a key is on its way
to one half, the `here` of a page of the other half does not count. That page is told
`"tab": false`, and leaves the key anew if it holds it: its tab was sent on and did not go
("Leave site?", answered with Stay), which a page takes to be so five seconds after it sent
the tab on, when it is still there. Where nothing is on its way, a `here` from the other half
counts while the last proof is no older than three minutes: two tabs that the browser made
from one share `T`, and may be on a half each.

A page that is left for the other half and could not hand the key over (the server did not
take the handover, or not in time) says `left`: what waits has its minute, and not the half
hour of a tab whose page is open. A key that was given and does not open under `T` is given
up (`gone`).

A page of the site that was brought a key by a handover, or was given one, and does not take it
(the site takes none that it has not held, next paragraph) *minds* it for the Drive: it says
`here`, `left` and `gone` as a page does that holds the key, and the server cannot tell the
two apart. It keeps the key nowhere, so it cannot leave it anew where nothing waits any more:
a word of its that got no answer is said again eight seconds later, until one is answered. When
it is left for the Drive it says nothing, as the page that arrives
there asks with `across`, which a `left` would refuse; only where `T` could not go along does
it say `left`. The next page of the site does the same as this one, by a note of the time that
is left for it in the tab's storage (`runedrop.minds`), good for one page and for a minute: a
page that a link or a reload brings, or the Back or Forward button where the browser tells the
page that is left that the tab stays on the site. Minding stops at the first answer that
nothing waits (`"tab": false`), when the page is given a key of its own, and when the session
is over. So a password typed on the Drive alone serves the Drive for as long as the tab stays
on either half.

The server forgets `stays` when the session ends, when the password changes, when the account
is deleted, when the account turns *lock on reload* on, when a page says that the tab left the
site or gave the key up (`gone`), and when it restarts. `T` is then all that is left in the
browser, and it stays there for as long as the tab does, through a logout and the next
sign-in: it opens nothing, and a tab whose halves had one each would be asked for the password
at every step between them. A page that holds `V` again leaves it anew. An account that locks
on reload has no `T` and leaves nothing: its pages are locked when the tab comes back to them.

Where the server keeps no more (a session's 32 tabs all gave a sign within three minutes, or
the account left as much as it may), a page goes on without: a reload hands the key on in the
tab's storage, as before there were two hosts, and the Back button between the halves asks
for the password. The page notes the refusal with the key it hands on, and asks again ten
minutes later, or at once when a key is typed in.

The site takes a key that waited only as it takes one from the Drive (next paragraph); the
Drive takes it as it is. What two origins cannot match exactly:

- a page that was left without the browser saying for where (an address typed in, a
  bookmark, the buttons, the tab closing) leaves the key waiting for one minute, in which a
  page of the other half that the tab reaches by the Back or Forward button is given it. On
  one host such a step found the vault locked. If that page's word never reaches the server,
  or a page that minds the key is left for a page of the Drive that never arrives, it is three
  minutes from the page's last `here`;
- a tab is asked for the password where it would not be on one host when a handover fails,
  when the server keeps nothing for it, when the site has never held the key and a page of it
  needs the vault (once), and when its two halves were both reached by a typed
  address and never by a link, each with the password typed: then each half made a `T` of
  its own, and the buttons ask until a link is followed, which takes one half's `T` to the
  other.

**A key the site takes back.** The Drive is where a stranger's file is shown, so the site does
not take a key on the Drive's word: a flaw there could otherwise hand the account page a key
of an attacker's making, under which the page would seal what the account stores next. The
site takes a key that it has held before. While a page of the site holds a vault key it keeps,
in the browser's storage for the site,

```
SHA-256("runedrop/v1/known-vault-key" ‖ 0x00 ‖ A ‖ vault ‖ V)
```

for the key held last. It opens nothing, and with `V` being 32 random bytes it says nothing
about it; all it can do is say yes to that very key. A key that comes from the Drive is held
only if this value fits, or if it is the key this browser keeps for the account itself (an
account that signs in through Google and left its key with nobody). Logging out removes the
value. The Drive keeps none, and takes what the site hands it: the site is where the key came
from.

**A key that only this browser keeps** is in the browser's storage for the site, and is never
copied into the Drive's. A tab that opens the Drive without a key, for such an account, is
sent to `/enter/` once with `?` in the secret's place. The page there asks who is signed in,
and if this browser keeps that account's key, it leaves a handover and sends the tab back with
its secret; if not, with `!`. A key that a tab of the site holds is not given out there:
`/enter/` is reached by an address anybody can write, and what a tab holds goes to the Drive
only with the person. If the server gave no answer, or would not take the handover just now,
the tab goes back with `*`: that says nothing about whether there is a key, and the Drive
offers to ask again, once for each time the person says so. A Drive that arrives with any of
these does not ask again by itself, and no tab asks twice within a minute, so a tab never goes
in circles.

**Logging out** on the site tells the site's tabs at once ("Where the vault key is", above). A
tab of the Drive is on another origin and hears nothing. So a page that holds a key asks the
server who is signed in: every minute, and when the tab is looked at again. (A page of the
site asks too: its question is also the sign that its tab is open.) The answer "not signed in"
forgets the key there, in every tab of that half; another account, or another vault, forgets
it too. A request that got no answer says nothing about the session, and the key stays. What
waited with the server for the account's tabs went with the session.

For fixed inputs (`H` the bytes 0 to 31, `A` sixteen bytes `0xa1`, the vault sixteen `0xb2`,
`V` thirty-two `0xc3`, the nonce twelve `0xd4`) the token and the sealed bytes are held by two
tests that must agree: one in the server, which makes them with the Rust core, and one of the
page's own code.

### My files

An account on a paid plan keeps its own files in My files, which the site and the `runedrop`
program call Drive. This document and the API keep the older name. They are private: no link that
anyone else could use opens them, and the server hands them only to the account that keeps
them. Names, folders and what the files hold stay with the account's keys.

**A file** is a transfer of exactly that one file, made the way a kept transfer is (with the
session, counted against the plan, stored apart from what expires), with its own random id and
secret `S`. Its keys, its content and its manifest are those of any transfer, unless it was saved
from somebody's link ("Saving a shared file", below); the manifest lists
the one file under the name it had when it was uploaded, without a folder. The server records
the transfer as private when it is made, and that never changes:

- to every request made the way a recipient makes one (`open`, `unlock`, `piece`) a private
  transfer is one that does not exist, whatever token comes with it. Its link, were it ever
  written out, opens nothing;
- it hands the manifest and a download address to a request that carries both the session of
  the account that keeps the file and the file's auth token: the session says who asks, the
  token that the asking browser holds the key;
- each download is counted against the plan's downloads, as a kept transfer's is.

A reader also takes a file whose manifest carries a content key beside the list, as that of a share
link to one file does ("Sharing files", below). It reads the file with that key in place of the
derived one, and puts that key in a share link to it. A key on the file itself is refused. Such a file
is one that was saved from a link ("Saving a shared file", below).

**Its entry.** What the account knows of a file is sealed as a vault item, under the item id
made from the file's id ("a thing with a public name"), and stored beside the file's record,
not in the vault's list:

```
{"v": 1, "kind": "file",
 "key": "<the part of the file's link after #>",
 "name": "<its name in My files>", "folder": "<the id of its folder; empty at the top>",
 "type": "<media type; empty if none>", "modified": <milliseconds since 1970; 0 if unknown>,
 "size": <plaintext bytes>,
 "set": "<its fingerprint, made as `set` is for one file; left out until it is uploaded>"}
```

`data` is at most 1 KiB here. The server gives the sealed bytes back with the list of files and
replaces them when the file is renamed or moved; the item's binding to the file's id keeps it from
putting one file's entry on another. An upload that is not finished has an entry without `set`,
and so has a saved file that no reader has read whole yet.

**A folder** is a vault item too, stored in a list of the account's folders under 16 random bytes
that are the folder's id:

```
{"v": 1, "kind": "folder", "name": "<its name>", "parent": "<the id of the folder it is in; empty at the top>",
 "trashed": <seconds since 1970, when it was put in the Trash; left out when it is not there>}
```

The server sees how many folders there are, not their names, nor which file or folder is in
which: that is said only inside the sealed items. A reader places a folder whose parent is
missing, or whose parents lead round in a circle, at the top, and a file whose folder is missing
at the top too.

**The Trash.** Putting a file in the Trash tells the server the moment, and taking it out tells it
to forget that moment; thirty days after it, the server deletes the file as its owner would.
Until then the file counts toward the plan's storage. A folder put in the Trash takes along
every file and folder in it, at the same moment, and its item records the moment. The server
does not know which files went together; the entries say. An account can have the password
asked again before a browser deletes files for good (its setting `confirm_delete`), so that a
session taken from a browser left open cannot; the Trash and its thirty days ask nothing more.

**Sharing files.** A share link lets whoever holds it download one file of My files, or several,
until the link ends, and the files themselves stay private. It looks like a transfer's link:

```
https://runedrop.app/d/<share id>#<base64url(0x01 ‖ T)>

share id   16 random bytes
T          32 random bytes, the share's own secret
```

Its keys are those of a transfer with id `share id`, secret `T` and the password, if one is set.
The server stores of it what it stores of a transfer: the verifiers of its auth token and of
its password proof, a sealed manifest, a download limit, an end, and which files it opens, in
order. Its manifest lists each file's own manifest entry, under the name the link gives it, and
carries each file's content key. A link to one file has the key beside the list:

```json
{"v":1,"files":[{"name":"report.pdf","size":5,"sha256":"…"}],"key":"<the file's content key, base64url>"}
```

A link to several files (at most 1000, and 100 GiB in all, as for a transfer) has one in every
file, and none beside the list. A name may be a path, when a folder was shared: each file of it,
under the folder's name and the folders between.

```json
{"v":1,"files":[{"name":"Holiday/map.pdf","size":5,"sha256":"…","key":"…"},{"name":"notes.txt","size":9,"sha256":"…","key":"…"}]}
```

The manifest is sealed under the share's meta key as any manifest is, and a reader refuses one
that mixes the two forms, or has a key that is not 32 bytes in base64url. A reader that finds
`key` beside the list decrypts the content with it instead of the content key it derived. One
that finds a key in every file reads each file from an object of its own: file `i` is the whole
content stream of the `i`-th object the server names, decrypted with that file's key, so its
chunks are numbered from 0 and its last chunk is marked as last. A file with no bytes is still
one sealed chunk, and is read and checked. The files' content, in the manifest's order, is the
content stream of the link.

So the holder of a share link can read those files, and their previews where the link shows them
("Previews", below), and nothing else: not a file's secret `S`, not its entry, not another file. The server cannot read or replace the keys, which are sealed
under `T`, nor change which object holds which file without the reader noticing, since each
object decrypts only under its own key and then must match its file's size and fingerprint. One
property stated above changes in scope: a stored object has one valid decryption for each link
that opens it, rather than for the object, since the key of a share link comes from the account
that made it.

The server answers a recipient's requests about a share id as it does for a transfer, with the
share's own tokens, password lock and download limit. For a link to several files it tells each
object's stored size, in the manifest's order, and hands out an address for each at once. A
download is counted once against the share's limit, and as the bytes of all its objects against
the plan's downloads. A share link stops opening when its owner stops it (the server deletes
it), when it ends or its downloads are used up, when any file it opens is put in the Trash or
deleted, when any is blocked, and when what the plan keeps is on hold. An address it handed out
before keeps working until it runs out, at most 24 hours later.

The account keeps a note of each link it made, so that its owner can copy the link again:

```
{"v": 1, "kind": "share", "key": "<the part of the share link after #>"}
```

sealed as a vault item under the item id made from the share id, and stored beside the share.
The share's password is not kept.

**What the server learns** of My files: how many files there are, the stored size of each and
when it was uploaded, put in the Trash and downloaded; how many folders; which file each share
link opens, its limits and when it is used; and which files have a preview, which are pictures and
videos ("Previews", below). Not names, not types beyond that, not which folder holds what, and
not what any file holds. An account whose vault key the service keeps is the stated
exception (see "The copy the service keeps"): the service could open its entries, and so its
names, as it could its vault.

**When a vault starts over**, what was sealed under the old key can no longer be opened. The
server removes the folders and the entries and notes. The files themselves stay, counted
against the plan, listed by size and date for their owner to delete; their keys are gone with
the old vault, and a share link already handed out keeps working for whoever holds it until it
is stopped.

### Saving a shared file

Someone who is given a link can keep its files in their own My files without downloading them and
uploading them again, and without the service storing the same bytes twice. The stored object stays
the one it is. What is made anew is a second file record that names it, with keys of its own around
the one key that opens it. In this section the *uploader* is the account that stored the object, and a
*saver* one that saved it.

**What the browser makes.** A saver needs a plan or credit and an open vault. For each file it wants of
the link, its browser draws a new id and a new secret `S'`, as for an upload, and makes from them what
every file of My files has: an auth token, an owner token, a meta key. It then seals

- a **manifest** of that one file, under the new meta key, with the file's name (without folders),
  its size, its fingerprint and, beside the list, the object's content key:

  ```json
  {"v":1,"files":[{"name":"report.pdf","size":5,"sha256":"…"}],"key":"<the content key, base64url>"}
  ```

  That is the key a reader of the link would decrypt the file with: the one its manifest carries, or
  else the one derived from the link and the password;
- an **entry**, under the saver's vault key, as for any file, whose `key` is the new secret. It has no
  `set`: the fingerprint is so far only what the link says. The first reader that has read the whole
  file and found the fingerprint right adds `set`. Without it, My files never takes the file for one
  that need not be uploaded again.

The content key `S'` would give is never used. Nothing is encrypted again, so no key and nonce are
used twice. From here on the file needs neither the link nor its password.

**The object's key check.** One object can be built to open as two different files under two keys
("What the server stores and checks", above). A saver keeps what their own link showed them, whatever
else the object opens as. So that the records can tell a link under another key apart, an object that
can be saved has one declared key, and is saved under no other:

```
key check = SHA-256("runedrop/v1/object-key" ‖ 0x00 ‖ content key)
```

The browser that makes a link which can be saved from sends it for each file. The first value an
object is given stays, and it is the uploader's: nobody else has a record of the object, and so a
link to it, before there is one. A saver's browser sends the value of the key it was given, and the
server refuses a save, or another link that can be saved from, whose value differs. The server
returns the value to nobody. For a reported link the operator's page computes the value of its key
and the server answers whether it is the same or another; the answer goes into the papers. The value
says nothing about a content key, which is 32 random-looking bytes. Where that key
depends on a password, somebody with both the link and a stolen database could test guesses against
it, as they already can against the verifier of the password proof.

**The list check.** For a transfer whose files are sealed apart, the sender declares every file at
once, in 32 bytes. They are the hash of a list of 1024 leaves, one for each position a manifest can have
and some to spare:

```
leaf i     = SHA-256("runedrop/v1/list-leaf" ‖ 0x00 ‖ i as 4 bytes ‖ begins as 8 bytes
                     ‖ stored size as 8 bytes ‖ key check of file key i)
list check = SHA-256("runedrop/v1/list" ‖ 0x00 ‖ leaf 0 ‖ leaf 1 ‖ … ‖ leaf 1023)
```

`begins` is where the file's sealed stream begins in the object. At a position where the manifest has no
file, `begins` is the sum of all the files' stored sizes and the stored size is 0; its file key is made
like any other. The server is given the list check when the transfer is made, in the place of a key check
and never beside one, and returns it to nobody. To save files, a browser sends all 1024 leaves once,
and for each file it wants what is in its leaf. The server makes that leaf from what was sent, compares it
with the one at the file's position, and compares the hash of all of them with the list check.

It refuses a position of 1000 or more, a stored size that no sealed stream has (so every spare leaf), a
stretch that reaches beyond the object, and one that overlaps a stretch of the same object that it has
written down for another position. An honest list has no overlaps. A sender who declared one file
at many positions could otherwise have it saved anew each time it was blocked.

What the server learns: that a transfer has two files or more, when it is made; and of a file that
somebody saves, its position, where it begins and its stored size. With them it learns how many files
come before it and how many bytes those hold together, how many bytes come after it, and of the last
file that it is the last. Of files that nobody saves it learns no more than that. The leaves tell it
nothing: each holds the hash of a key that nobody can guess.

A saver's browser makes the leaves from the manifest its link opened. If the sender declared something
else than they show, the save is refused: a saver keeps what their link showed them, or nothing.

For a reported link to such a transfer the operator's page makes the list check from the link, and the
key check of each file that somebody saved, and the server answers for each whether it is the same.

**What the browser sends.** One request with the saver's session, or an API key that may write, and:
the link's id, its auth token and its password proof if it has one; the mark of the vault; and for
each file its *position in the link's list*, the new id, the new tokens, the key check, the sealed
manifest and the sealed entry. At most 500 files go in one request, and all of them are saved or none.
It never sends the link's secret, a content key, or the name of an object. Which object a position
stands for is the server's to look up, so that nobody can save what their link does not open.

**What the server checks,** in one step with writing the records:

- everything it checks before it gives out a download address for that link: token, password proof
  (under the same lock), the end, a block, the Trash, the hold after a plan's end;
- that the link may be saved from (below), and the key check;
- that the account does not keep this object already, as its uploader or as a saver. The answer then
  names the file it has, so a request sent twice saves once. Only records the account still keeps
  count here: one that was deleted while evidence is held is as gone for this answer as for every
  other;
- the saver's plan and vault, the number of files, the room for the full stored size of each, and the
  hourly allowance for uploads, of which each saved file uses one.

**Which links can be saved from.** Share links to files of My files, and links to transfers, kept or
not: of one file, or of several that are sealed apart. The server cannot count the files in a sealed
manifest. It goes by what the sender declared when the transfer was made: a key check for one file, a
list check for several. That files sealed as one stream are not declared as one file is the page's
doing, and a program that does so makes records that readers refuse.

The sender decides for each link, and the server holds to it. A link made before this existed cannot
be saved from: its sender was told that deleting the file removes it. A link with a download limit
cannot either. This is a rule of the service and not of the cryptography: whoever can download a file
can also upload it again.

**What a save counts as.** One download in the link's own count, so that its sender sees that the
files were taken; it moves the end of a transfer that lasts while it is downloaded, as a download
does. No bytes against the sender's plan, since none are read. For the saver:

- the full stored size of each file counts toward what the plan keeps, as if it had been uploaded;
- a saved file does *not* raise what the plan may download. The server keeps a second sum for that, of
  the files the account uploaded itself. Fetching a saved file counts against the saver's downloads
  like any other. This stays so after the uploader has deleted the file: a limit that rose at that
  moment would tell every saver of it.

**Reading and sharing a saved file.** A reader that finds `key` in the manifest of a file of My files
uses it in place of the content key it derived, as it does for a share link to one file. A share link
to a saved file carries the key from that manifest, not the derived one. The size and the fingerprint
are checked as always, for the first time when the whole file is first read. Playing a video reads
pieces, whose tags are checked and whose fingerprint is not.

Readers from before this get it wrong. `runedrop` up to 0.2.0 refuses such a file as damaged, and the
site's page would put the derived key in a share link, which then opens nothing. So readers that know
saved files are released first, and saving is offered only after that.

**One object, several records.** The server keeps to these rules:

1. *The last record takes the object along.* Removing the last record and marking the object as going
   are one step. Going is final: a going object is not saved, not moved to another store and not set
   aside, and a copy of it that was under way is given up. The mark stays, and the sweep tries again,
   until every store the object lay in has confirmed that it is gone. While a hold on the object is
   open, the last record goes without it: the object is set aside, and is going when its last hold
   ends.
2. *Owners are apart.* What an account does with its file (rename, move, Trash, delete, share, let its
   plan end) changes nothing for any other account's file.
3. *A block is on the object.* It stops every record and every link that leads to it. The records stay
   listed, as blocked. The block ends when the last hold that asked for it is released, and then
   everything works as before. When the last hold on the object has ended and a block still stands,
   because a hold ran out without being released, the object goes with all its records. So it does
   when an operator removes the file, which ends its holds. Each account that still keeps a record
   is told, unless telling is forbidden for the object or for one of the accounts that keep it. An
   account whose record was withdrawn is never told: for it the file was gone long before.
4. *A hold is on the object,* whichever record or link it was begun for, and the object stays while one
   is open. An object can have several, one for each report or request, each with the record it was
   begun for; a second one is not taken for more of the first. A hold covers two records besides: the
   uploader's, if there still is one, and the one whose link was reported. If either account deletes
   its file or itself, that record is withdrawn and not removed: gone for everybody, and kept for the
   hold. What the service knows of those two accounts is written down with the hold. Any other saver's record goes when that saver deletes it, and nothing
   about them is written down. A hold on an account covers that account's records, which are withdrawn
   and not removed, and the objects they name. It covers no other account's record, and writes
   down nothing about the uploaders of what the account saved.
5. *Set aside only when nobody may fetch it.* A held object is moved out of reach of the addresses
   handed out for it when it is blocked, or when no account is left that may fetch it, and not before.
6. *A place is written down once,* for the object and not for each record. So is a move.
7. *A report notes what it names when it arrives:* the object of each file its link opens, and the
   link's sealed manifest. Whoever deletes a link after it was reported does not take the operator's
   way to the file along, as long as another record keeps the object. The note holds nothing: an
   object still goes with its last record until an operator begins a hold. The note, the manifest and
   the link's key go together: when the report is dealt with, or with the evidence if a hold on the
   object is open then. A report about a link that has already ended finds nothing.

**When the sender deletes the file,** or their plan or account ends, their links stop and their space is
free. Accounts that saved it keep it. With no saver left, the object is deleted in the same step, as
today. The page says this where a link is made and where a file is deleted, and says it the same way
whether or not anybody saved the file.

**Links that expire.** A transfer that expires is saved from like a kept one: the saver's record names
the transfer's own object, at once, and nothing is copied. Its sender gives the key check when the
transfer is made. The seven rules hold for it as they stand. The transfer has no account, and nothing
says who sent it, before and after. Its own record stands where the uploader's does in rule 4: a hold
on the object covers it, and when the transfer ends meanwhile the record is withdrawn and not removed.

The transfer still ends when it would have, by its time or its sender's hand: its record goes, and the
link with it. What a saver keeps does not. Two things follow.

- *Where the object lies.* An object is stored under `tmp/` while the transfer it was sent as lasts, and
  its class is the object's and not the record's: a saver's record is kept and its object may still lie
  there. Once that transfer has ended and a saver's file names the object, the server moves it, sealed
  as it is, to where kept files lie, under `keep/` and the same id. That is done once in the object's
  life, by the steps every move takes: the copy is whole before the record of the object changes, and
  what it leaves behind is deleted when the last address handed out for it has run out, or at once
  when nobody may fetch the object any more. The saver's file can be fetched before, during and after.
  A hold changes nothing about when the object moves: a transfer that is held and has ended is gone
  for everybody, and the address a saver is handed must not tell them of the hold. An object that no
  saver keeps any more, and that only a hold still needs, stays where it lies.
- *How much one account may save so.* Where kept files lie in another store than transfers that expire,
  the bytes of that move pass through the server; where one store holds both, the store copies them
  itself. Either way an account can save as many bytes a day from links that expire as one visitor
  can send in a day (five of the largest transfers). Every save from such a link counts, whether or
  not its object is ever moved. A file the account has already counts nothing. Until an object has
  been moved, its bytes count against the room that transfers without a plan share.

**Several files of one transfer.** What a saver keeps of such a transfer is a *section* of its object:
the sealed stream of one file, whole. The server writes a section down as an object with a random id
of its own, and with it the object it lies in, its position, where it begins, its stored size and its
key check, all of them as the sender declared them. A position has one section at most for as long as the
object is written down, also when no record names it any more and only a hold keeps it. Whoever saves the
same file of the same transfer gets a record of the same section. Nothing is saved from an object that is
blocked, nor at a position whose section is. The account that keeps a transfer may save a file of it like
anybody else, and pays for it like anybody else.

In what follows a transfer *has ended* when its record is removed, or is withdrawn because a hold keeps
it. A section is an object to the seven rules, to the allowances and to the sums of what accounts keep, with
its own size. These rules come on top:

1. *A section that lies in an object has no bytes of its own.* It has no store and no key, leaves nothing
   behind, and adds nothing to any sum of what is stored. When its last record and its last hold are
   gone, its row goes, and no store is asked for anything.
2. *An object in which a section lies is not going,* whatever became of its records and holds, and its row
   is not deleted. It is going in the step that takes the last section out of it, or lets the last one
   go, if its transfer has ended and no hold is on it. This follows from what is written down, and is not
   a step of its own that a crash could leave out.
3. *No address of the object is handed out for a section.* While the transfer lasts nothing is copied. A
   reader asks to download the section, which is counted at the section's size, and gets a pass. With
   it, it asks for the stretches it wants, counted in the section's own bytes. For each the server answers
   with an address that fetches those bytes and no others, good for ten minutes, and the range to ask
   storage for. The rest of the object opens under no key the holder was given, and no address they were
   given reaches it. The same requests go on working when the section is copied out in the meantime.
4. *When the transfer has ended,* kept or not, the server copies out each section that a record names, a
   withdrawn one too, sealed as it is, to where kept files lie, under `keep/` and the section's id. A
   section that is blocked, or that only a hold still needs, goes to `held/` and its id in the same way. The
   copy is whole before the record of the section changes, and that step looks again whether the transfer
   has ended, neither is going, the object is not blocked, and the section goes to where it should; if
   not, the copy is given up. From then on the section is an object like any other and lies in no other.
   Its position, where it began and its key check stay with it; which object it came from is forgotten
   with that object.
5. *The object goes with what nobody saved* as soon as rule 2 lets it, at once, as a transfer does from which
   nothing was saved. An address of a stretch that was handed out just before then finds nothing. The
   reader asks for the stretch again, and is given one for where the section lies now.
6. *A block on the object is on every section of it* that is still written down as its own, those copied
   out as well. While it stands no section is copied out. A block on a section, begun for a saver's
   own share link, is on that section only: the transfer's own link goes on handing out the same bytes until
   the object is blocked too, and the operator's page says so. When a blocked object goes because its
   block outlived its holds, or because an operator removed it, its sections go with all their records.
7. *A hold on the object keeps all of it.* Its sections are copied out when the transfer ends all the same:
   when they move must not tell anybody of the hold. The object is set aside only when its transfer has
   ended and no section that somebody may fetch lies in it, and what it leaves at its old address goes
   at the same moment as it would without the hold.
8. *A hold on a section* covers, besides the record it was begun for, the record of the transfer the
   section came from, as the uploader's, for as long as the object is written down. The fingerprint of a
   held section is of its own bytes, wherever they lie. A blocked section is not set aside while the
   transfer lasts, since that would take the transfer along: no new address is given for it, and those
   given before run out within ten minutes.
9. *A report of the transfer's link* notes the object. When the object goes, the sections that came from
   it take its place in the reports that are still open.
10. *After the database is restored from a copy* a section may be said to lie in an object that is gone,
    because it was copied out later. If its own key holds an object of its size, it lies there.

**Considered, and not chosen.**

- *A copy in the store for kept files at the first save from a link that expires.* It stores the bytes
  twice while the link lasts, a save has to wait for it and can fail when the link ends first, a block
  has to reach two objects, and the sender could tell a first save from a later one by its time.
- *A copy of the object for each saver,* made inside the store. It needs none of the seven rules, and a
  delete would stay the end of the bytes. It stores the same bytes once for every saver, though, which
  is what saving is meant to avoid.
- *Finding equal files of different uploaders.* It takes keys made from the content, and then anyone
  who has a file can find out whether somebody stores it here.
- *Several files as one stream, and a record of a stretch of it.* The stretch would open under the key
  of the whole transfer. Whoever saved one file and shared it on would hand out the key to all the
  others, and the files at both of its ends would be cut in the middle of a chunk.
- *One object for each file of every transfer.* It needs no sections, but the server would learn the
  number of files in every transfer and the size of each, whether or not anybody ever saves one, and
  a folder of a thousand small files would be a thousand uploads.
- *Saving a transfer of several files whole, as one thing.* A saver would pay for files they did not
  want, and could delete none of them to have its space back.
- *Declaring the files openly when the transfer is made.* It is simpler, and tells the server the number
  and the sizes of the files in every transfer.
- *A hash tree over the leaves.* A save would send ten hashes for each file and not a list of 1024. It
  binds and hides the same, and is one more thing to get wrong.
- *Copying a section when it is saved.* It needs almost none of the ten rules. It stores the bytes twice
  while the transfer lasts, for good when that is kept, and how long a save takes would tell a saver
  whether somebody saved the file before.
- *Handing out the address of the whole object for a section.* Whoever saved the smallest file of a transfer
  could fetch all of it, counted as that file, also after its sender deleted it.
- *Not recording which object an account's file names.* The server has to delete files when a plan
  ends, block them after a report and count them, with the owner's browser closed. It cannot do that
  with a name only the browser can read.

### API keys

An account on a paid plan, or with credit, may give programs keys of their own (API v1,
documented at runedrop.app/developers). A program does what the site does, with the same core
and the same rule: it encrypts and decrypts, and the server stores what it cannot read. A key is made in the owner's browser,
which has the vault open, and it is shown there once.

```
K      16 random bytes, the key's id (public)       the server finds the key by it
Ks     32 random bytes, the key's secret            only in the program
check  the first 4 bytes of SHA-256("runedrop/v1/api-key" ‖ 0x00 ‖ K ‖ Ks)
text   "rdk_" ‖ base64url(K ‖ Ks ‖ check)            74 characters, what the owner copies

auth token   = KDF(Ks, "api-key-auth", K)            sent with every request; the server keeps its verifier
wrapping key = KDF(Ks, "api-key-wrap", K)            never sent
```

The check catches a key that was mistyped or cut short before anything is sent. The prefix lets
programs that look for leaked secrets recognise one. A program sends `K` and the auth token,
never the text: the text holds `Ks`, from which the wrapping key comes.

A key that may read My files is given the vault key, wrapped by the browser that made it:

```
seal(wrapping key, nonce, "runedrop/v1/vault-key" ‖ 0x00 ‖ 0x04 ‖ A, V)      60 bytes
```

A key that may only send is given no copy, and cannot read the vault.

**The inbox.** A program leaves the account a note of each link it sends, so that the link is
listed with the others on the account's pages. It seals the note to the vault's inbox, an X25519
key pair made from the vault key:

```
inbox secret = KDF(V, "vault-inbox", A)                                   clamped as X25519 does
inbox        = X25519(inbox secret, 9)                                    the public key
sealed inbox = seal(wrapping key, nonce, "runedrop/v1/api-key-inbox" ‖ 0x00 ‖ A ‖ K, inbox)    60 bytes
```

Every key carries the sealed inbox, which the browser made with it. The program opens it with
its wrapping key, so it knows the inbox is the account's own: the server cannot give it another
key to read the notes with. For each note it draws a fresh X25519 secret `e`:

```
E           = X25519(e, 9)
note key    = KDF(X25519(e, inbox) ‖ E ‖ inbox, "inbox-note", A)
padded      = length (4 bytes) ‖ note ‖ zero bytes up to a multiple of 256
sealed note = E ‖ seal(note key, nonce, "runedrop/v1/inbox-note" ‖ 0x00 ‖ A, padded)
```

A shared secret of all zero bytes is refused, on both sides. The note is at most 16 KiB, like an
item. It holds exactly what the site seals into the vault for a link it sent:

```
{"v": 1, "kind": "sent", "id": "<transfer id>", "key": "<the part of the link after #>",
 "owner": "<the owner token>", "created": <seconds since 1970>,
 "expires": <seconds since 1970; 16725225600 for a link that is kept>,
 "names": ["<up to three file names, 120 characters each>"], "count": <files>,
 "bytes": <plaintext bytes>, "password": <true or false>,
 "kept": true,                  only for a kept link
 "idle": true,                  only for a link that lasts while it is downloaded
 "set": "<the files' fingerprint as a set, base64url>"}
```

The command-line program (`crates/cli`) writes the same note for every link it sends, unless
told not to (`--no-note`).

The browser opens the notes when it opens the vault, seals each as the vault item of that
transfer (as if it had sent the link itself), and deletes the note. A note is checked as a vault
item is: one that does not open, or holds anything but a sent link, is deleted and filed nowhere.
Only the vault key opens a note: not the program that left it, and not the server.

**What the server keeps** of a key: `K`, the verifier of its auth token, the name its owner gave
it, what it may do, when it was made and last used (to the minute), until when it works, and
the two sealed values. A key cannot open what another key was given (the wrapping key is the
key's own and binds `A`), and no key can make, see or revoke keys.

**A key stops** when its owner revokes it, when its time is up, and when a password is set with
a code from the mail or the vault starts over: whoever got into the account may have made one,
and what the key carries is of a vault the account may no longer have. The notes go with a vault
that starts over: nothing opens them any more. While the account has no plan or credit its keys
rest, and work again when it has one.

## Previews

A preview is a small picture of a file: a copy of a picture, or one frame of a video, at most 512 pixels on
its longer side. The browser of whoever has the file makes it, seals it, and hands it to the server, which
puts it in object storage, in a bucket apart from the files, and cannot see it. Pages show previews in lists
of files, so that nobody has to fetch a file to know which one it is. A preview is a help and never a
promise: a file without one shows an icon, and a reader treats a preview that is missing, damaged or against
a rule below as none.

Previews are kept apart from what they show. The content, its keys and its fingerprints are the same
with and without them, a reader that knows nothing of them opens every link as before, and one can be
made for a file that was stored long ago.

**Keys.** They come from the secret of the record a preview belongs to: a transfer, or a file of My
files, with its id and its `S`.

```
previews key  = KDF(S, "previews")                    without a password
previews key  = KDF(S ‖ P, "previews+password")       with one
preview key i = HKDF-SHA-512(previews key), no salt, 32 bytes out,
                info = "runedrop/v1/preview" ‖ 0x00 ‖ id ‖ i as 4 bytes
```

`i` is the preview's slot, from 0 (below); a file of My files has one slot, 0. The previews key seals
nothing. A preview key leads back neither to it nor to another preview's key, and to no key of the
file: whoever is given one can open that one preview and nothing else.

**Sealing.** Every sealed preview is 16 384 bytes, whatever is in it:

```
plaintext = length of the picture as 4 bytes ‖ picture ‖ zero bytes up to 16 356
sealed    = nonce ‖ AES-256-GCM(key = preview key i, nonce, aad = "runedrop/v1/preview" ‖ 0x00, plaintext)
```

`nonce` is 12 fresh random bytes every time, also when the same picture is sealed again. A picture is
thus at most 16 352 bytes. A length of 0 is an empty preview: it says that this file has none, and
looks to the server like any other. The zero bytes are checked on opening.

The key names the record and the slot, so a preview that is handed out for another file, another slot or
another link does not open. The associated data need not name them, and does not, because someone who has
a share link opens the preview of a file whose id the link does not tell.

**What a picture may be.** A preview comes from whoever made the link, and is drawn by whoever opens it
without being asked. So a reader hands to its browser only what is one of two things from the first byte
to the last, and tells the browser which of the two it is:

- *WebP*: `RIFF`, the exact length, `WEBP`, and then one still, lossy picture: a single `VP8 ` chunk that
  is a key frame, and nothing else. No `VP8X` header, no `VP8L` (the lossless format), no `ALPH`
  (transparency, which is packed losslessly too), no other chunk, nothing after the end.
- *JPEG*: 8 bits, one component or three, baseline or progressive, one frame header, at most 16 scans, and
  only the segments it takes to draw it (`DQT`, `DHT`, `DRI`, the frame and its scans, `APP0` with a JFIF
  header that holds no picture of its own, and Adobe's `APP14`). Nothing after the end marker.

Either is between 1 and 512 pixels on each side, by its own header, which is read before anything is
decoded. No animation, no transparency, no lossless WebP, no colour profile, no Exif, no XMP, no comment,
and never SVG or any other type. So a stranger's preview reaches two decoders of a reader's browser, that
of lossy WebP and that of JPEG, and no third.
The core does this check (`crates/core/src/preview.rs`), for whoever seals a preview and whoever opens one.

**Making one.** From pixels only: the browser decodes the file, draws it smaller, the right way up, and
encodes what it drew. So nothing of the file's own metadata, a place where a photo was taken among it, is in a
preview. Every preview is drawn on white, on a canvas that holds no transparency: where the file can be
seen through, its preview shows white. The browser then reads what its encoder wrote. A WebP that is not
one lossy picture, as a browser writes that packs a canvas losslessly, is not used: that picture and
every later one the page makes are JPEG, and a browser that writes neither makes no previews. The
segments and chunks an encoder adds that are not on the lists above are taken out before sealing
(`clean`): the `VP8X` header and colour profile that Chromium puts around the picture, Exif, XMP,
comments, chunks nobody knows. A WebP with `ALPH`, with `VP8L`, that moves, or with more than one picture
is refused there and not made into something else. Whatever cannot be made, for its format, its size or
the time it takes, is left out, and the upload does not wait for it.

The largest picture a browser decodes for a preview has 64 million pixels, and fewer on a device that
says it has little memory (`navigator.deviceMemory`, which Chromium reports): 16 million with 1 GB or
less, 24 million with 2 GB, 40 million with 4 GB. That holds when sending and in My files alike.

**The previews of a transfer** are a row of slots. The sender's browser decides before the upload which
files it means to make a preview of, by their names and sizes, and marks them in the manifest:

```json
{"v":1,"files":[{"name":"a.jpg","size":5,"sha256":"…","preview":true},{"name":"b.txt","size":9,"sha256":"…"}]}
```

`preview` is `true` or left out. The slot of a marked file is the number of marked files before it. It is
allowed in either version of the manifest, but not on a file that carries a key, nor beside one. A
marked file whose preview could not be made has an empty one in its slot.

The number of slots is a power of two, from 1 to 1024: the smallest that holds the marked files. Those
left over are filled with empty previews. The server is told the number of slots when it is handed the
first of them, and so learns about how many pictures and videos a transfer holds, not which files they are. All
slots together may take no more room than the transfer itself, or one slot where that is smaller; a
sender with more files to mark leaves the rest unmarked.

The slots are handed over in blocks: slots 0 to 31, 32 to 63 and so on, the only block of a smaller row
being the whole row. A block is stored once. It is not replaced, by the sender or by anyone: a second
one for the same place is refused, and a sender whose answer was lost takes that refusal for success. They
may arrive during the upload and after it, as the link does not wait for them. A reader that asks for a
slot which has not arrived is told that there is none.

Previews need no file, so a transfer that is begun and never uploaded could hold a row of them for the day
the server waits for its upload. Of transfers on no plan that are still being uploaded the server therefore
takes only so many in all, a sixteenth of the room there is for previews. When that part is full, a block
is refused (`previews-full`) while the upload runs and taken once it is complete: the sender's browser
keeps such a block and sends it once more then. The sender waits for nothing, and a block that was taken
during the upload stays whatever happens to the tab afterwards.

A sender who switches previews off makes none. The manifest marks no file and the server is told nothing.

**The preview of a file in My files** is slot 0 of a row of one, under the keys of the file's own id and
secret. Its owner's browser makes it when the file is uploaded, or later: when the owner opens the
picture or the video, or by itself for what is on the screen (below). The server says in the list of
files which have one.

It can be replaced, and the rule is the same whether the second one comes a year later or from another
tab at the same moment: each is sealed with a nonce of its own, the server keeps the one that was
stored last, whole, and lets go of the other. Neither browser needs to know of the other.

**A share link** opens the previews of its own files and no others. For each file that may have one, the
link's manifest carries the preview key of slot 0:

```json
{"v":1,"files":[{"name":"a.jpg","size":5,"sha256":"…","preview_key":"<base64url>"}],"key":"…"}
{"v":1,"files":[{"name":"a.jpg","size":5,"sha256":"…","key":"…","preview_key":"<base64url>"},{"name":"b.txt","size":9,"sha256":"…","key":"…"}]}
```

`preview_key` is 32 bytes and allowed only where the file's content key is in the manifest too. The server is
told that the link shows previews, and hands none out for a link that was not made so. Its owner can switch
them off for a link: then the manifest carries no such key either, and neither the recipient nor the
server could undo it. A preview made after the link was opens with the same key and is shown from then on.
Links made before there were previews show none.

A preview key adds 60 bytes to a file's entry. A link to 1,000 files with names of 255 bytes, each with
its key and its preview key, seals to 502,300 bytes, under the limit of 524,288 for a manifest
(`a_share_of_a_thousand_files_with_the_longest_names_and_preview_keys_fits`). With paths longer than
about 277 bytes for every one of 1,000 files the list no longer fits with the preview keys, and still
does without them up to about 337: the browser then leaves all preview keys out and makes the link
without previews, and does not refuse the link.

**Whether a new link shows previews** is its maker's choice, when sending and when sharing from My files.
The switch is on until it is touched, except for a link with a limit on its downloads: there it is off
until its maker switches it on, because a preview is seen without a download and the limit does not count it.

**A file saved from a link** has a preview of its own, like any file of My files. The saver's browser opens
the previews the link shows it, seals them again under the keys of its new files, and stores them for its own
account. No preview is shared by two records, as the file's bytes are: a saver is given no key by which it
could open what another account stores, and deleting one's preview takes nobody else's away. Such a
preview is what the link's sender put there. It is made anew from the file itself when the saver's browser
has read the whole file and found its fingerprint right.

**What a browser makes by itself.** While its owner looks at a folder of My files, the browser makes the
previews that the pictures and videos on the screen do not have yet. On the screen is a row or a tile that
is in the window or less than 200 pixels above or below it. So what a person
sees when a folder opens is filled in without a scroll, the rest of a long folder as they scroll to it, and
a file that nobody scrolls to is not fetched for this. For that it downloads the files, or the
part of a video that holds one frame, in the way it does when they are opened. Each such download counts
on the plan like any other, a video at its full size although 16 MiB of it are read at most, and tells the
server that it is for a preview (`for_preview`), so that it does not count towards the
file being one that is downloaded a lot. How many it makes, how large the files may be and when it stops
is the browser's decision: pictures up to 20 MiB; in a day a two-hundredth
of what the plan may download in a month and never more than 5 GB; nothing once half of the plan's
downloads are used; two files at a time and one video, in one tab of a browser at a time. It begins nothing
in a tab that is not looked at, while its owner does something else, or where the browser asks for little
data. What it had begun it finishes, also when its owner goes to another folder meanwhile: it is counted
already, and would be counted again.

A download that gives no preview is paid for nothing, so the browser fetches no file of which it knows
that:

- *Not a kind it does not draw.* Before anything is fetched it finds out, without a download, what it
  makes of each kind of file that lacks a preview: of a video by asking its player (`canPlayType`), of a
  picture of a kind that only some browsers draw (AVIF, WebP, TIFF, HEIC, HEIF) by drawing a sample of a
  few hundred bytes that is part of the page. A kind it does not draw is not
  fetched and nothing is noted or stored for it: another browser of the account that draws it may still
  make those previews.
- *Not a kind it could not ask about,* once three files of that kind in a row were fetched and could not
  be drawn. That is counted for the kind and not for the file, and one that is drawn starts the count anew.
- *Not a file it began before and did not see the end of.* The file's id is written down in the browser
  before the download begins and taken out when the attempt is over, however it went. One that is still
  there at the next visit was under way when the tab went away without a word, as a tab does that a file
  was too much for, and is not begun again by this browser. A browser that cannot keep such a note
  fetches nothing for previews. The tabs of a browser share the note and take turns at the work (a lock
  of the browser, `navigator.locks`), and each reads the note anew as its turn begins: what one tab
  downloaded today and what failed there holds in the others, and a file that another tab is at is waited
  for and asked for again, not taken for one that was left. A browser without such locks lets two tabs
  work at once, which can fetch a file twice.
- *Not a file saved from somebody else's link.* Its preview is made when its owner opens it.
- *Not a file of which another browser found that it gives none.* A file of a kind the browser draws that
  was fetched and gave no picture all the same is given an **empty preview**: sealed and stored like any
  other, so the server cannot tell it from one that holds a picture, and to every browser of the account
  it says that one was tried. Before it stores one, the browser asks once more whether the file has a
  preview by now, and leaves a picture that another browser stored meanwhile. A picture with more pixels
  than any device decodes here gets one too. What failed for a reason of this browser or this moment gets
  none and is noted in this browser alone: a kind that could not be asked about, more pixels than this
  device decodes, time that ran out, an encoder that failed.
- *Nothing while a picture it made waits to be stored.* Such a picture is kept in the page, 32 of them at
  most, and only the storing is tried again: after 1, 2, 4, 8, 16, 30 and then every 60 minutes, or as
  long as the server asks if that is longer, never more than a day. Until one is stored nothing is
  fetched, in this visit or the next, and then one file at a time until a preview is stored again. Where
  the server refused, which lasts until something changes (`storage-full`, `plan-needed`, `credit-low`,
  `previews-full`, `no-previews`), the next visit fetches nothing for a day, as only a preview could find
  out whether it did. One that is made meanwhile, of a picture that its owner opens, ends the wait.
- *Nothing for a while after a file that was counted did not come.* The server counts a download as it
  gives the address, so one that storage or the connection then does not hand over is paid for as well.
  One whose address never arrives, because the connection went or the server restarted, may be counted
  and is taken for counted; one that was refused is not. A download of which nothing comes for a minute
  has not come, and neither has one that is not done after half an hour: a connection that says nothing
  more would otherwise keep every tab of the browser from its turn. A slow one is finished.
  Such a file is not fetched again in that visit, and once that happened twice this browser lets it be.
  And no other is fetched before the same growing waits are over, in no tab and at no visit, and then one
  at a time until one comes.
- *Not a file that the end of the page interrupted twice.* What is under way when the page is left, loaded
  again or locked was counted, or may have been a moment before, and the page hears no more of it. It is
  noted as one that did not come, and used part of the day's downloads, but nothing waits for it. A phone
  ends a tab in the background without telling it. So what is under way when the tab is hidden is noted in
  the same way, in place of the note that it was begun, and that is taken back when the tab is looked at
  again or sees the end of the file. No such mark runs out: a browser whose owner never stays for as long
  as a download takes lets the files be, and they get their previews when they are opened.

Files that were interrupted or did not come before are fetched after all others on the screen, which are
taken from the top down.

When its owner opens a picture or plays a video, the preview is made of what is there already and costs no
download; it takes the place of an empty one. The browser's note (`runedrop.previews` in its local
storage) holds the account's id, the bytes downloaded for previews today, up to 1,000 files of which none
could be made or that did not come, up to 200 that were begun and not ended, a count for each of up to 32
kinds of file, and until when it waits, for the store or after files that did not come. A list that is
full is not shortened to make room: such a browser begins nothing more. The server is told nothing of the
note. It is with the Drive's own host, which logging out on the site does not reach: the Drive removes it
when it finds that nobody is signed in any more, or somebody else, within a minute if it is open, locked or
not, and otherwise when it is next opened.

**Where they lie.** In object storage and not in the server's database or on its disk: one object for each
block of a transfer, one for each file of My files, in a bucket that holds previews and nothing else, with
a key that opens no other bucket. An object is named by random bytes that say nothing, a new name for each
one stored. The database holds which record and block an object belongs to and how many slots it has.

A bucket that takes previews is given a mark with the first of them: one more object, `marks/<random>`, 16
random bytes whose name the database keeps. The server stores, writes off and deletes previews only in a
bucket that has its mark. One that answers without it is another bucket that has come to stand under the
same name, or the right one emptied, and "no such object" from it says nothing about any preview.

**Who is given a preview, and when.** The server carries sealed previews in its own answers and gives no
address for them, unlike for files: it fetches them from storage, passes them on and keeps nothing. So each
request is looked at when it is made, and nothing given out earlier works on:

- for a link: whoever could download from it at that moment, after the same proofs: the auth token, the
  password proof if there is a password, and a download left. Nothing once the link has ended, was stopped,
  is blocked, or has used up its downloads;
- for a file of My files: the session of the account that keeps it, with the file's auth token.

Asking for previews is no download. It uses up none, does not lengthen the life of a transfer that lasts while
it is downloaded, and is not counted against a plan's downloads. It has limits of its own:
what one visitor asks for is counted against that visitor, whether there is a preview or not, and what is
read from storage against the link it is read for. So nobody can use up for others what they did not read,
and one link cannot use up what the others have.

An account whose plan has ended keeps seeing the previews of its own files, also after its downloads have
stopped and its files are handed to nobody: they belong to the list of what it keeps, like the names. It
stores no new ones until it has a plan again.

**They live and die with the record.** A preview belongs to one record and goes when that goes, by whichever
way: deleted, expired, thirty days in the Trash, at the end of a plan, removed with its account. It is no
part of the file's stored object, so it stays where it is when that object is moved, copied, taken out of
another or given a new name, and there is nothing to set aside when a link is blocked. When a vault is started
over they stay with its files: the owner's browser has lost their keys as it has the files', and a share link
made before still opens both.

**What is held as evidence keeps its previews** until the hold ends, as they are something the link showed.
The record stays, and with it what it has. A preview of it that is replaced while a hold covers the record,
its stored object or its account is set aside and not deleted, and so is the record of one that storage
loses: it counts for nobody and is shown to nobody, lies where it lay, and goes when no hold covers its
record any more. Storing is never refused for a hold. Whoever stores a preview, a person or a browser by
itself, is answered as always and cannot tell that there is one.

What a hold found is written down with it, half a minute after it began: how many objects of previews
counted then for everything it covers, and one fingerprint of them all, which is the SHA-256 of the SHA-256
of each object, those put in ascending order first. It does not change when the objects are moved to
another bucket, and anybody who is handed the objects can work it out. A block that a held transfer is
given later is kept like the others and is not in the fingerprint.

**What the server learns** besides: that a file of My files has a preview, so that it is most likely a
picture or a video; about how many of those a transfer holds; which slots, or which files of a share link, a
visitor's browser asked for, which is what is on the screen and a few files after it; and that a browser
fills in missing previews, from files that are read one after another and then have one. It learns nothing
of what a preview shows, how large the picture in it is, or whether there is one in a given slot.

A preview that storage has lost is one that is not there: an icon, and in My files the owner's browser
makes it again.

**What it can still do.** It can withhold a preview, or hand out an older one of the same file in place of a
newer. A sender can put any small picture in a preview: that it matches the file is checked by nobody until the
file is opened, and only the file is checked against its fingerprint.

## Test vectors

`crates/core/tests/vectors/v1.json` holds, for fixed inputs: every derived key and verifier, the
check value of each content key, the intermediate Argon2id salt and output, sealed chunks, hashes of sealed streams at the chunk
boundaries, and sealed manifests. Byte `i` of every test plaintext is `i mod 251`.
`v1-apart.json` holds two of those transfers with their files sealed apart: each file's key and
its key check, where its sealed stream begins in the object and its stored size, its leaf, four of
the leaves at positions without a file (the first, 999, 1000 and 1023), the SHA-256 of all 1024
leaves back to back, the list check, and the sealed version 2 manifest. One object is three small
files, one of them empty, and is given whole. The other has an empty file, a file longer than a chunk
and one of exactly a chunk, and is given by its length and the hashes of its streams. Under `refused`
it holds what a reader must refuse of the small one: manifests (an unknown version, none, version 2
with one file, with a key beside the list, on one file and on every file), objects (cut short, a
stream missing, bytes after the end, two streams exchanged, the files sealed as one stream, under
the content key, under each other's keys, under another transfer's file keys, a changed byte) and
stored sizes that are not the sum. `stored_size` holds the least and the most a transfer sealed apart
is stored as, and sizes outside them.
`v1-previews.json` holds previews, for the transfers of `v1.json`: pictures as browsers' encoders wrote them
(WebP as Chromium writes it, with a header and a colour profile; WebP as libwebp writes it, the picture
alone; JPEG as Firefox writes it) and what is kept of each; the previews key of each transfer, and for four
slots the preview key and the SHA-256 of what is sealed, an empty preview among them; the manifest of a
transfer that marks files, in both versions, and those of two share links; the slots for so many files, and
the most a transfer of a given stored size may mark; and under `refused` pictures and manifests a reader
must refuse, a WebP with transparency and a lossless one among them, and under `refused.encoded` what an
encoder may write that no preview is made of (Chromium's WebP with transparency, libwebp's lossless one).
`v1-account.json` holds the same for accounts: the Argon2id output, login proof, verifier and
password key for a password, a recovery code as text and its key, both wrapped copies of the
vault key, sealed items, and the item ids made from names. Under `by_service` it holds an
installation's secret as bytes and as the text the settings take, the kept key made from it,
and the copy of the vault key wrapped under that. `v1-api-key.json` holds API keys: the text
and its check, the auth token and its verifier, the wrapping key, the vault key and the inbox
sealed for the key, the inbox's key pair, and notes sealed with fixed ephemeral secrets.

```sh
cargo test -p runedrop-core                       # the Rust core against the vectors
node scripts/verify-vectors.mjs --no-wasm        # an independent implementation in JavaScript
npm run wasm && node scripts/verify-vectors.mjs   # the same, and the browser build of the core
```

No answer in these files may change for v1. A change means links already handed out would stop
opening, or people could no longer open their vaults. Answers for something new may be added.

## What this does not protect against

- **A preview that lies.** It shows what the sender put there, which need not be the file ("Previews",
  above).
- **The page itself.** The code that does all of the above is delivered by the RuneDrop server.
  Whoever controls that delivery could serve code that leaks keys. A strict content-security
  policy, no third-party scripts and integrity hashes narrow this; they do not remove it.
- **The link.** Anyone who gets the link gets the files, unless a password is set and sent by
  another route. A password is only as strong as it is hard to guess.
- **Sizes and timing.** The server sees how much data a transfer holds, when it was made and when
  it was fetched.
- **The devices at each end.** Malware on the sender's or recipient's machine sees the files.
- **Being locked out by someone who has the link.** The lock on wrong passwords cannot tell a
  guesser from the real recipient, so a person who holds the link but not the password can keep a
  protected transfer locked by guessing wrong. They learn nothing and get nothing; the recipient
  waits. The alternative, no lock, would let that same person guess without limit.
- **What the server can still do to a vault.** For an account with a password or a recovery
  code it cannot read an item or make one up. It can withhold items, or hand back an older copy
  of one that was since changed or deleted.
- **The service itself, for an account whose key it keeps.** An account without a password and
  without a recovery code has its vault key with the service. Whoever holds the database and
  the installation's secret can read that vault and make items for it, and each link in it
  opens the files of its transfer. So can whoever signs in as the account, or reads the mail of
  its address and, where it has an authenticator app turned on, has the app or a backup code
  too. A recovery code turned on, or a password set, ends this from then on; it does
  not take the key back from someone who had it before.
- **A lost password, with no recovery code turned on or with the code lost too.** Nobody else
  holds a way into the vault, RuneDrop included. For an account that signs in with Google, has
  no recovery code and has not left its key with the service, the same goes for losing the one
  browser that keeps the key, or that browser's stored data. The links themselves keep working
  for whoever has them.

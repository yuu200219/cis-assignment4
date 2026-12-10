Put one ASCII-armored public key per contributor here, named after the contributor:

    gpg --armor --export alice@example.com > alice.asc
    gpg --armor --export bob@example.com   > bob.asc

Only *.asc files are read. These keys are the trust root — they are baked into the
image on purpose, never fetched from the repository being verified.

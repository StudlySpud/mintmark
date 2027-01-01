# Test data

`openssh-10.6-hybrid.*`: a message, its signature and the `allowed_signers` line for it, made on
2027-01-01 by the `ssh-keygen` of Debian's `openssh-common` 1:10.6p2-1~bpo13+1 with a throwaway
`ssh-mldsa44-ed25519` key, whose private half was deleted at once. Made with
`ssh-keygen -t mldsa44-ed25519` and `ssh-keygen -Y sign -n mintmark/v1`, and changed by nothing since.

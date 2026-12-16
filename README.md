# Bastion SecOps website

One-page company site for **Bastion SecOps: Always on Guard™**.

- `index.html`: the whole site (HTML, CSS and a little JavaScript in one file, no build step)
- `.nojekyll`: tells GitHub Pages to serve the files as they are

## Before going live

1. Replace the sample address `contact@bastionsecops.com` in `index.html` with the real contact email.
2. Check every claim on the page is true today (services offered, hours of coverage).
3. Finish the USPTO trademark search for "Bastion SecOps" and "Always on Guard".

## Publish with GitHub Pages

1. Repo → **Settings** → **Pages** → **Source: Deploy from a branch** → **main** / **root** → **Save**.
2. Custom domain: add a `CNAME` file containing `bastionsecops.com`, then point the domain's DNS at GitHub Pages
   (A records 185.199.108.153, 185.199.109.153, 185.199.110.153, 185.199.111.153, or a CNAME for `www` to `<user>.github.io`).
3. Tick **Enforce HTTPS** once the certificate is issued.

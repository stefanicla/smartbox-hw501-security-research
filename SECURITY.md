# Security policy

## What this repository is

This is a security research publication, not the vendor's product repository.
It contains sanitized documentation, diagrams, and analysis scripts. It does not
contain firmware, exploit tooling, or a supported product.

## Reporting a problem in this repository

If you find a mistake, a broken link, a leaked identifier, or a script that
behaves unsafely, please report it privately:

- **Contact:** GitHub Security Advisories for this repository. Open the
  **Security** tab and choose **Report a vulnerability**; do not open a public
  issue.
- **Scope:** the repository content and its scripts.
- **Please include:** the file, the problem, and a minimal reproduction if
  relevant.

Do not open a public issue for a suspected secret leak. Do not upload private
research material to a third-party service.

## Reporting a problem in the device

This repository is not a vendor disclosure channel. If you have a security
concern about the SmartBox HW501 or a related product, contact the manufacturer
or the appropriate national CERT/CSIRT. See `DISCLOSURE.md` for the status of
this research's own disclosure process.

## What this repository does not offer

- No bug bounty.
- No commitment to test a device.
- No authorization to test a device you do not own or have permission to test.
- No warranty that the published findings apply to every firmware version or
  hardware revision.

## Safe use of the scripts

The scripts are for an authorized laboratory environment. Read
`scripts/README.md` before running anything. Several scripts require a device on
an isolated network and explicit flags. Do not run them against devices you do
not own or have written permission to test.

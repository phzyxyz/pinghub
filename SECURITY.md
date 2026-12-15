# Reporting security concerns

Please report a suspected vulnerability privately. Keep sensitive details out of public issues, pull requests, screenshots and discussions.

## Contact the maintainers

On [Pinghub’s GitHub security page](https://github.com/phzyxyz/pinghub/security), choose **Report a vulnerability** when available.
If the option is missing, ask a maintainer for a private reporting channel. A public request should say only “Please provide a private security contact.”
Wait for a private channel before sending any information about the issue.

If you received a private preview, you can also contact the person who supplied it through the same private channel.

## What to include privately

- The affected component, version or commit from `pinghubd --version`, operating system and installation method.
- The access and configuration needed to see the problem, the expected behavior and the observed impact.
- A minimal example using synthetic data and an isolated instance you control. Include any workaround you have verified.

Leave out real passwords, cookies, API tokens, authenticator seeds, recovery codes, private keys, full configuration exports and customer traffic.
If you accidentally shared a credential, revoke or rotate it and notify the affected operator privately.

## Versions and scope

During the first release cycle, please identify the exact source revision or preview package. There is no stable maintenance branch yet.
Reports about the daemon, console, CLI, packaged images and bundled plugin tools are welcome.
If a third-party plugin is involved, include its name and version. Report problems specific to that plugin privately to its publisher too.

For deployment precautions, see [management access](docs/first-use.md#management-access), [dashboard protection](docs/first-use.md#dashboard-protection) and [recovery](docs/operations.md#stabilization-and-recovery).

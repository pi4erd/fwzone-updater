# fwzone-updater

A tool that syncs the firewalld zone source to a specific interface's IPv6 GUA.

## Run

To run:

```bash
# Using the config file
fwzone-updater -c /path/to/config/file

# Using arguments directly
fwzone-updater eth0 home
```

## Config

The example configuration is in [default.conf](default.conf) or, if you've
installed the program, in `/etc/fwzone-updater.conf`.

## License

All source files in this repository are licensed under MIT license.
See [LICENSE.txt](LICENSE.txt)

# RNS report-capacity regression test

Build the user-space test with:

```sh
make -C tools/rns/tests
```

Run it on a system with the fixed RNS module and `/dev/rns` available:

```sh
sudo tools/rns/tests/rns_report_caps
```

The test sends oversized `areas_cap` and `killed_buf_cap` values and expects
`E2BIG` before either ioctl reaches allocation or operation. It skips when the
RNS device is unavailable.

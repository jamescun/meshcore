# meshwatch

![meshwatch](../../docs/img/meshwatch.png)

```sh
go install go.jamescun.com/meshcore/cmd/meshwatch@latest
```

meshwatch is a command-line utility that connects to a device running the [MeshCore KISS Radio Modem](https://blog.meshcore.io/2026/08/27/kiss-modem-intro) firmware, and decodes and logs every MeshCore packet observed.


## Usage

```
meshwatch v1.0 - listen for MeshCore packets with KISS Radio Modem.
usage: meshwatch --device <modem> [options...]

OPTIONS:
  --help           show usage information.
  --device <path>  path to serial or USB serial device (use ? for list).
  --version        show version information.

ENVIRONMENT:
  NO_COLOR=<any>  force disable colored output.
```

To list the available serial devices (including USB serial devices), run:

```sh
$ meshwatch --device \?
/dev/ttyACM0
```

To connect to one of the devices above, run:

```sh
$ meshwatch --device /dev/ttyACM0
```

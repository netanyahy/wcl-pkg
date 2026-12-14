# wcl-pkg

Static Go package manager (`CGO_ENABLED=0`) for **White Cat Linux** backed by [https://pkg.ptzcats.ru/](https://pkg.ptzcats.ru/).

## Build

```sh
CGO_ENABLED=0 go build -ldflags="-s -w" -o wcl-pkg main.go
```

## Usage

```sh
sudo wcl-pkg sync
wcl-pkg list [--installed]
wcl-pkg search <query>
wcl-pkg info <pkg>
sudo wcl-pkg install [-y] <pkg>...
sudo wcl-pkg update [-y] [pkg...|all]
sudo wcl-pkg remove [-y] <pkg>...
```

## License

BSD-2-Clause — see [LICENSE](LICENSE).

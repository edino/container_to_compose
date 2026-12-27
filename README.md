# container_to_compose

Writes Docker Compose files from the containers that are running: their settings and volumes, one file per container.

| Script | What it does |
|---|---|
| `container_to_compose.py` | one Compose file per running container |
| `container_to_compose_generator.py` | the longer version: asks for a folder and for network details, and also writes one file for the whole stack |

## Use

Needs Python 3, Docker, and two Python packages: `pip3 install docker pyyaml`.

```bash
curl -sLo /tmp/container_to_compose.py https://raw.githubusercontent.com/edino/container_to_compose/main/container_to_compose.py
sudo python3 /tmp/container_to_compose.py
```

**Look through the files before you share them:** a container's settings can hold passwords and keys.

Tested in 2024 on Ubuntu 20.04 with Python 3.8.5 and Docker 20.10.

## License

GPL-3.0, see [LICENSE](LICENSE).

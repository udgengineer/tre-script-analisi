# wifi-analyzer

Agafa un `.pcap` d'una captura Wi-Fi i una traça `.gpx` del mòbil, i en treu mapes i gràfiques per veure què hi havia a l'aire.

Ho vam fer per un projecte de la universitat, on havíem de caminar pel campus capturant trànsit 802.11 en mode monitor. Donat el pcap i el gpx, l'script els creua per timestamp (per cada trama, interpola les coordenades entre els dos punts GPS més propers en el temps) i deixa tota la sortida dins una carpeta.

## Què en surt

- 2 mapes HTML interactius (APs, heatmap de RSSI)
- 14 gràfiques PNG: canals, fabricants, tipus de trama, encriptació, randomització MAC, probe requests, mDNS, hostnames DHCP, etc.
- Un `resum.md` amb els números principals

## Com s'executa

```bash
pip install -r requirements.txt
python3 analyze.py captura.pcap ruta.gpx -o resultats/
```

El pcap ha de portar les capçaleres RadioTap, que és on viu el RSSI. Per generar-ne un, vam fer un script complementari, [capture](https://github.com/udgengineer/tre-script-captura).

## Notes

- El parseig de mDNS i DHCP només agafa el que va en clar, així que de xarxes encriptades pràcticament no en surt res. És esperable.
- El lookup OUI de fabricants es refresca a cada execució (via `mac-vendor-lookup`), així que la primera vegada cal Internet.
- Ho hem corregut tot sobre Ubuntu amb dues targetes D-Link DWA-160 (xipsets Atheros AR9170 i Ralink RT557), les dues van bé.
- Per la traça GPS vam fer servir [Open GPX Tracker](https://github.com/merlos/iOS-Open-GPX-Tracker) a iOS, però qualsevol app que exporti `.gpx` estàndard amb timestamps UTC hauria de servir igual. Això sí, cal que el rellotge del mòbil i el del portàtil vagin sincronitzats, perquè el merge va per timestamp.
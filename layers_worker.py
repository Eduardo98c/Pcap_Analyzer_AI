"""Processo di lavoro per il caricamento parallelo (vedi layers.scan_parallel): legge un blocco del pcap e scrive i TSV.
Si avvia come script separato (non importa app.py né rilancia il programma principale, a differenza di multiprocessing con «spawn» su Windows).
Uso: python layers_worker.py '<json: pcap, levels, dest, part>' → stampa una riga JSON con il risultato."""
import json
import sys
from pathlib import Path

import layers

if __name__ == "__main__":
    args = json.loads(sys.argv[1])
    res = layers.scan(Path(args["pcap"]), args["levels"], Path(args["dest"]), part=tuple(args["part"]))
    print(json.dumps(res))

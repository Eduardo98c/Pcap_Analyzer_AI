# Execution Scripts

Questa cartella contiene gli **script Python deterministici** del progetto.

## Principi degli Script di Esecuzione

1. **Deterministici**: Stesso input = stesso output, sempre
2. **Testabili**: Ogni script deve poter essere testato in isolamento
3. **Ben commentati**: Documentazione inline chiara
4. **Singola responsabilità**: Ogni script fa una cosa sola, bene

## Struttura di uno Script

```python
#!/usr/bin/env python3
"""
Nome Script: descrizione breve

Obiettivo:
    Descrizione dettagliata di cosa fa lo script.

Input:
    - param1: descrizione
    - param2: descrizione

Output:
    - Descrizione dell'output

Esempio di utilizzo:
    python nome_script.py --input file.pcap --output results.json
"""

import os
import sys
from dotenv import load_dotenv

# Carica variabili d'ambiente
load_dotenv()

def main():
    """Entry point principale."""
    pass

if __name__ == "__main__":
    main()
```

## Script Esistenti

Gli script verranno aggiunti qui man mano che il progetto evolve.

## Dipendenze

Assicurati di avere installato le dipendenze necessarie:
```bash
pip install -r requirements.txt
```

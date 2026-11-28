# Brand Guidelines & Frontend Specifications: Pcap Analyzer

## 1. Visione del Brand
L'interfaccia deve riflettere l'identità di una **ICT & Cybersecurity Company**. Lo stile deve essere professionale, pulito e altamente tecnologico, ispirato ai framework di sicurezza moderni (DORA, NIS2). L'utente deve percepire affidabilità e precisione analitica.

---

## 2. Specifiche Tipografiche
* **Font Primario:** Sans-serif moderno (es. *Inter*, *Montserrat* o *Roboto*).
* **Titolo Principale (H1):** * **Grandezza:** 48px / 3rem
    * **Peso:** Bold (700)
    * **Colore:** Anthracite (#2C3E50)
    * **Allineamento:** Centrato
* **Testo Pulsanti:**
    * **Grandezza:** 14px / 0.875rem
    * **Trasformazione:** Uppercase (Tutto maiuscolo)
    * **Letter Spacing:** 1px

---

## 3. Layout e Struttura Pagina
La pagina deve essere concepita come una **Dashboard minimale a focus centrale**.

### Elementi Principali:
1.  **Header:** Logo aziendale posizionato in alto a sinistra.
2.  **Sezione Centrale (Hero):**
    * **Titolo:** `Pcap Analyzer - Consulthink`
    * **Input Area:** Una barra di caricamento file sia Drag & Drop che con scelta file da pc, dal design sottile, bordo grigio chiaro (#D1D1D1).
    * **Container Pulsanti:** Posizionati orizzontalmente sotto la barra di input.
3.  **Footer:** Riferimenti testuali minimi e icone di conformità (es. Security Assessment, Compliance).

---

## 4. Componenti UI (Design dei Pulsanti)
Ispirati ai selettori "APPROFONDISCI" delle linee guida aziendali:

| Elemento | Stile | Colore Fondo | Colore Testo | Bordo |
| :--- | :--- | :--- | :--- | :--- |
| **Analisi Completa** | Filled | #1A237E (Navy) | #FFFFFF | Nessuno |
| **Analisi Smart** | Outlined | Trasparente | #1A237E | 1px solid #1A237E |

* **Border Radius:** 2px (quasi squadrati per un look tecnico).
* **Hover Effect:** Transizione fluida (0.3s). Il pulsante Outlined si riempie leggermente, il pulsante Filled aumenta la luminosità.

---

## 5. Palette Colori (HEX)
* **Background Principale:** #FFFFFF (Bianco puro)
* **Primary Blue:** #1A237E (Blu Istituzionale)
* **Secondary Blue:** #00B0FF (Ciano per accenti grafici/mesh)
* **Text Primary:** #333333 (Grigio scuro)
* **Text Secondary:** #757575 (Grigio medio per descrizioni)

---

## 6. Note per lo Sviluppo Frontend
* **Griglia:** Utilizzare Flexbox per centrare perfettamente il blocco "Analyzer" sia verticalmente che orizzontalmente nella viewport.
* **Sfondo Grafico:** Inserire un'immagine in background con opacità ridotta (10-15%) che richiami una trama a rete (Mesh) o nodi interconnessi, tipica del settore ICT, come mostrato nei riferimenti brand.
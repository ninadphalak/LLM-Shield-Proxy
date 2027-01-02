"""Made-up texts with people's names in seven languages, and texts with no name in them.

Every language has the same 26 sentences with names and the same 26 without, written in that
language. Each sentence with a name is filled with 6 of the 12 names of its language. All people and companies are
invented. The cities and universities are real.

Marks in a sentence:

    {full} {first} {last}   the name; {LAST} and {FULL} in capitals
    {full:gen}              a Polish case: gen, dat, acc or ins
    (zadzwonił|zadzwoniła)  the form for a man | for a woman
    [O:...] [P:...]         a company or other organisation, a place
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any, Dict, List, NamedTuple, Tuple

CORPUS_VERSION = 1
FILLS = 6

LANGUAGES = {
    "de": "German",
    "fr": "French",
    "es": "Spanish",
    "it": "Italian",
    "nl": "Dutch",
    "pl": "Polish",
    "en": "English",
}

KINDS = {
    "full": "First and last name in a sentence",
    "title": "Last name after a title (Mr., Frau, pani)",
    "first": "First name alone",
    "form": "In a form or a signature",
    "capitals": "Last name or whole name in capitals",
    "lower": "All in lower case, as in a chat",
}


class Text(NamedTuple):
    id: str
    language: str
    kind: str  # a key of KINDS, or "none"
    text: str
    names: List[Tuple[int, int]]
    others: List[Tuple[int, int]]  # organisations and places


# m or f, first name, last name. The last two of each list are common among people who moved there.
NAMES: Dict[str, List[Tuple[str, str, str]]] = {
    "de": [
        ("m", "Thomas", "Schneider"), ("f", "Sabine", "Hofmann"), ("m", "Jürgen", "Weiß"),
        ("f", "Katrin", "Müller-Lang"), ("m", "Lukas", "Becker"), ("f", "Heike", "Vogel"),
        ("m", "Uwe", "Krämer"), ("f", "Johanna", "von Reden"), ("m", "Florian", "Zimmermann"),
        ("f", "Anneliese", "Groß"), ("m", "Mehmet", "Yıldız"), ("f", "Olena", "Bondarenko"),
    ],
    "fr": [
        ("m", "Julien", "Lefèvre"), ("f", "Camille", "Moreau"), ("m", "Étienne", "Garnier"),
        ("f", "Françoise", "Dubois"), ("m", "Jean-Pierre", "Rousseau"), ("f", "Élodie", "Petit"),
        ("m", "Mathieu", "de La Tour"), ("f", "Sylvie", "Chevalier"), ("m", "Benoît", "Marchand"),
        ("f", "Aurélie", "Lemaire"), ("m", "Karim", "Benali"), ("f", "Fatou", "Diallo"),
    ],
    "es": [
        ("m", "Javier", "García Márquez"), ("f", "Lucía", "Fernández"), ("m", "Álvaro", "Muñoz"),
        ("f", "Carmen", "Ruiz Ortega"), ("m", "Sergio", "Navarro"), ("f", "Inés", "Castillo"),
        ("m", "Íñigo", "Etxeberria"), ("f", "Rocío", "Delgado"), ("m", "Pablo", "Ibarra Peña"),
        ("f", "Montserrat", "Puig"), ("m", "Youssef", "El Amrani"), ("f", "Ioana", "Popescu"),
    ],
    "it": [
        ("m", "Marco", "Rossetti"), ("f", "Giulia", "Bianchi"), ("m", "Niccolò", "Ferrari"),
        ("f", "Chiara", "D'Angelo"), ("m", "Alessandro", "Conti"), ("f", "Francesca", "Greco"),
        ("m", "Matteo", "Lo Presti"), ("f", "Elisabetta", "Marchetti"), ("m", "Davide", "Fontana"),
        ("f", "Beatrice", "De Santis"), ("m", "Arben", "Hoxha"), ("f", "Mihaela", "Ionescu"),
    ],
    "nl": [
        ("m", "Jeroen", "de Vries"), ("f", "Marieke", "van den Berg"), ("m", "Bram", "Janssen"),
        ("f", "Sanne", "Bakker"), ("m", "Willem", "van Dijk"), ("f", "Femke", "Visser"),
        ("m", "Sjoerd", "Hoekstra"), ("f", "Anouk", "Meijer"), ("m", "Daan", "Mulder"),
        ("f", "Lotte", "van 't Hof"), ("m", "Murat", "Demir"), ("f", "Naima", "Bouazza"),
    ],
    "en": [
        ("m", "Oliver", "Bennett"), ("f", "Charlotte", "Hughes"), ("m", "Declan", "O'Rourke"),
        ("f", "Siobhan", "Gallagher"), ("m", "George", "Whitaker"), ("f", "Imogen", "Clarke-Shaw"),
        ("m", "Callum", "MacLeod"), ("f", "Beth", "Pritchard"), ("m", "Harry", "Thornton"),
        ("f", "Eleanor", "Marsh"), ("m", "Arjun", "Mehta"), ("f", "Zainab", "Hussain"),
    ],
}  # fmt: skip

CASES = ("nom", "gen", "dat", "acc", "ins")
# A name that ends in ".": the same in every case.
_POLISH = """
m Piotr Piotra Piotrowi Piotra Piotrem / Wiśniewski Wiśniewskiego Wiśniewskiemu Wiśniewskiego Wiśniewskim
f Agnieszka Agnieszki Agnieszce Agnieszkę Agnieszką / Wójcik.
m Łukasz Łukasza Łukaszowi Łukasza Łukaszem / Zieliński Zielińskiego Zielińskiemu Zielińskiego Zielińskim
f Małgorzata Małgorzaty Małgorzacie Małgorzatę Małgorzatą / Kowalczyk.
m Krzysztof Krzysztofa Krzysztofowi Krzysztofa Krzysztofem / Nowak Nowaka Nowakowi Nowaka Nowakiem
f Zofia Zofii Zofii Zofię Zofią / Dąbrowska Dąbrowskiej Dąbrowskiej Dąbrowską Dąbrowską
m Paweł Pawła Pawłowi Pawła Pawłem / Król Króla Królowi Króla Królem
f Katarzyna Katarzyny Katarzynie Katarzynę Katarzyną / Szymańska Szymańskiej Szymańskiej Szymańską Szymańską
m Grzegorz Grzegorza Grzegorzowi Grzegorza Grzegorzem / Pietrzak Pietrzaka Pietrzakowi Pietrzaka Pietrzakiem
f Ewa Ewy Ewie Ewę Ewą / Nowicka-Lis Nowickiej-Lis Nowickiej-Lis Nowicką-Lis Nowicką-Lis
m Andrij Andrija Andrijowi Andrija Andrijem / Kowalenko Kowalenki Kowalence Kowalenkę Kowalenką
f Oksana Oksany Oksanie Oksanę Oksaną / Szewczenko.
"""

WITH_NAMES: Dict[str, Dict[str, List[str]]] = {
    "en": {
        "full": [
            "Please draft a reply to {full} about the delayed delivery.",
            "The contract was signed by {full} on behalf of the tenant.",
            "{full} called this morning and asked for a refund.",
            "Our new colleague {full} starts on Monday in accounting.",
            "Summarise the meeting between {full} and the works council.",
            "The patient {full} has been taking the medicine for two weeks.",
            "Can you check whether {full} has paid the March invoice?",
            "I spoke to {full}, who is not happy with the offer.",
            "According to {full}, the server was already down at noon.",
            "Write a reference letter for {full}, who worked here for three years.",
        ],
        "title": [
            "Dear (Mr.|Ms.) {last}, thank you for your application.",
            "(Mr.|Ms.) {last} would like to move the appointment.",
            "The complaint from (Mr.|Ms.) {last} is still open.",
            "Please forward the file to (Mr.|Ms.) {last}.",
        ],
        "first": [
            "Hi {first}, thanks for your quick answer.",
            "{first} is on holiday until Friday, please write to the team.",
            "Can you ask {first} whether the room is free?",
            "I have already discussed it with {first}.",
        ],
        "form": [
            "Customer: {full}\nOrder: two office chairs\nStatus: open",
            "Name: {last}, {first}\nDepartment: purchasing",
            "Kind regards\n{full}\nCustomer service",
        ],
        "capitals": [
            "Passenger: {LAST} {first}",
            "THE ACCOUNT OF {FULL} IS BLOCKED",
        ],
        "lower": [
            "can you write to {full} that the parcel is late",
            "{full} has not paid yet, what should i do",
            "remind me to call {first} tomorrow",
        ],
    },
    "de": {
        "full": [
            "Bitte entwirf eine Antwort an {full} wegen der verspäteten Lieferung.",
            "Der Vertrag wurde von {full} im Namen des Mieters unterschrieben.",
            "{full} hat heute Morgen angerufen und möchte das Geld zurück.",
            "(Unser neuer Kollege|Unsere neue Kollegin) {full} beginnt am Montag in der Buchhaltung.",
            "Fasse das Gespräch zwischen {full} und dem Betriebsrat zusammen.",
            "(Der Patient|Die Patientin) {full} nimmt das Medikament seit zwei Wochen.",
            "Kannst du prüfen, ob {full} die Rechnung vom März bezahlt hat?",
            "Ich habe mit {full} gesprochen, das Angebot gefällt (ihm|ihr) nicht.",
            "Laut {full} war der Server schon mittags nicht mehr erreichbar.",
            "Schreibe ein Arbeitszeugnis für {full} nach drei Jahren im Betrieb.",
        ],
        "title": [
            "(Sehr geehrter Herr|Sehr geehrte Frau) {last}, vielen Dank für Ihre Bewerbung.",
            "(Herr|Frau) {last} möchte den Termin verschieben.",
            "Die Beschwerde von (Herrn|Frau) {last} ist noch offen.",
            "Bitte leiten Sie die Akte an (Herrn|Frau) {last} weiter.",
        ],
        "first": [
            "Hallo {first}, danke für deine schnelle Antwort.",
            "{first} ist bis Freitag im Urlaub, bitte schreib dem Team.",
            "Kannst du {first} fragen, ob der Raum frei ist?",
            "Das habe ich schon mit {first} besprochen.",
        ],
        "form": [
            "Kunde: {full}\nBestellung: zwei Bürostühle\nStatus: offen",
            "Name: {last}, {first}\nAbteilung: Einkauf",
            "Mit freundlichen Grüßen\n{full}\nKundendienst",
        ],
        "capitals": [
            "Fahrgast: {LAST} {first}",
            "DAS KONTO VON {FULL} IST GESPERRT",
        ],
        "lower": [
            "kannst du {full} schreiben, dass das paket später kommt",
            "{full} hat noch nicht bezahlt, was soll ich tun",
            "erinnere mich daran, morgen {first} anzurufen",
        ],
    },
    "fr": {
        "full": [
            "Rédige une réponse à {full} au sujet de la livraison en retard.",
            "Le contrat a été signé par {full} au nom du locataire.",
            "{full} a appelé ce matin et demande un remboursement.",
            "(Notre nouveau collègue|Notre nouvelle collègue) {full} commence lundi à la comptabilité.",
            "Résume la réunion entre {full} et le comité d'entreprise.",
            "(Le patient|La patiente) {full} prend le médicament depuis deux semaines.",
            "Peux-tu vérifier si {full} a payé la facture de mars ?",
            "J'ai parlé avec {full}, l'offre ne lui convient pas.",
            "Selon {full}, le serveur était déjà en panne à midi.",
            "Écris une lettre de recommandation pour {full}, après trois ans chez nous.",
        ],
        "title": [
            "(Cher Monsieur|Chère Madame) {last}, merci pour votre candidature.",
            "(M.|Mme) {last} souhaite déplacer le rendez-vous.",
            "La réclamation de (M.|Mme) {last} est toujours ouverte.",
            "Merci de transmettre le dossier à (M.|Mme) {last}.",
        ],
        "first": [
            "Bonjour {first}, merci pour ta réponse rapide.",
            "{first} est en congé jusqu'à vendredi, merci d'écrire à l'équipe.",
            "Peux-tu demander à {first} si la salle est libre ?",
            "J'en ai déjà parlé avec {first}.",
        ],
        "form": [
            "Client : {full}\nCommande : deux chaises de bureau\nStatut : en cours",
            "Nom : {last}, {first}\nService : achats",
            "Cordialement\n{full}\nService client",
        ],
        "capitals": [
            "Passager : {LAST} {first}",
            "LE COMPTE DE {FULL} EST BLOQUÉ",
        ],
        "lower": [
            "peux-tu écrire à {full} que le colis arrive plus tard",
            "{full} n'a pas encore payé, que dois-je faire",
            "rappelle-moi d'appeler {first} demain",
        ],
    },
    "es": {
        "full": [
            "Redacta una respuesta para {full} sobre el retraso de la entrega.",
            "El contrato fue firmado por {full} en nombre del inquilino.",
            "{full} llamó esta mañana y pidió la devolución del dinero.",
            "(Nuestro nuevo compañero|Nuestra nueva compañera) {full} empieza el lunes en contabilidad.",
            "Resume la reunión entre {full} y el comité de empresa.",
            "(El|La) paciente {full} toma el medicamento desde hace dos semanas.",
            "¿Puedes comprobar si {full} ha pagado la factura de marzo?",
            "He hablado con {full} y no le convence la oferta.",
            "Según {full}, el servidor ya no funcionaba al mediodía.",
            "Escribe una carta de recomendación para {full}, tras tres años en la empresa.",
        ],
        "title": [
            "(Estimado Sr.|Estimada Sra.) {last}, gracias por su solicitud.",
            "(El Sr.|La Sra.) {last} quiere cambiar la cita.",
            "La reclamación (del Sr.|de la Sra.) {last} sigue abierta.",
            "Por favor, envíe el expediente (al Sr.|a la Sra.) {last}.",
        ],
        "first": [
            "Hola {first}, gracias por tu rápida respuesta.",
            "{first} está de vacaciones hasta el viernes, escribe al equipo.",
            "¿Puedes preguntar a {first} si la sala está libre?",
            "Ya lo he hablado con {first}.",
        ],
        "form": [
            "Cliente: {full}\nPedido: dos sillas de oficina\nEstado: abierto",
            "Nombre: {last}, {first}\nDepartamento: compras",
            "Un cordial saludo\n{full}\nAtención al cliente",
        ],
        "capitals": [
            "Pasajero: {LAST} {first}",
            "LA CUENTA DE {FULL} ESTÁ BLOQUEADA",
        ],
        "lower": [
            "puedes escribir a {full} que el paquete llega más tarde",
            "{full} todavía no ha pagado, qué hago",
            "recuérdame llamar a {first} mañana",
        ],
    },
    "it": {
        "full": [
            "Prepara una risposta a {full} sulla consegna in ritardo.",
            "Il contratto è stato firmato da {full} per conto dell'inquilino.",
            "{full} ha chiamato stamattina e chiede un rimborso.",
            "(Il nostro nuovo collega|La nostra nuova collega) {full} inizia lunedì in contabilità.",
            "Riassumi l'incontro tra {full} e il consiglio di fabbrica.",
            "(Il|La) paziente {full} prende il farmaco da due settimane.",
            "Puoi controllare se {full} ha pagato la fattura di marzo?",
            "Ho parlato con {full}, l'offerta non va bene.",
            "Secondo {full}, il server non funzionava già a mezzogiorno.",
            "Scrivi una lettera di referenze per {full}, dopo tre anni con noi.",
        ],
        "title": [
            "(Gentile Sig.|Gentile Sig.ra) {last}, grazie per la Sua candidatura.",
            "(Il Sig.|La Sig.ra) {last} vuole spostare l'appuntamento.",
            "Il reclamo (del Sig.|della Sig.ra) {last} è ancora aperto.",
            "Si prega di inoltrare la pratica (al Sig.|alla Sig.ra) {last}.",
        ],
        "first": [
            "Ciao {first}, grazie per la risposta veloce.",
            "{first} è in ferie fino a venerdì, scrivi al gruppo.",
            "Puoi chiedere a {first} se la sala è libera?",
            "Ne ho già parlato con {first}.",
        ],
        "form": [
            "Cliente: {full}\nOrdine: due sedie da ufficio\nStato: aperto",
            "Nome: {last}, {first}\nReparto: acquisti",
            "Cordiali saluti\n{full}\nServizio clienti",
        ],
        "capitals": [
            "Passeggero: {LAST} {first}",
            "IL CONTO DI {FULL} È BLOCCATO",
        ],
        "lower": [
            "puoi scrivere a {full} che il pacco arriva più tardi",
            "{full} non ha ancora pagato, cosa devo fare",
            "ricordami di chiamare {first} domani",
        ],
    },
    "nl": {
        "full": [
            "Schrijf een antwoord aan {full} over de vertraagde levering.",
            "Het contract is door {full} namens de huurder ondertekend.",
            "{full} belde vanochtend en wil het geld terug.",
            "Onze nieuwe collega {full} begint maandag op de boekhouding.",
            "Vat het gesprek tussen {full} en de ondernemingsraad samen.",
            "De patiënt {full} gebruikt het medicijn sinds twee weken.",
            "Kun je nagaan of {full} de factuur van maart heeft betaald?",
            "Ik heb met {full} gesproken, het aanbod is niet goed genoeg.",
            "Volgens {full} lag de server er rond het middaguur al uit.",
            "Schrijf een getuigschrift voor {full}, na drie jaar in ons bedrijf.",
        ],
        "title": [
            "Geachte (heer|mevrouw) {last}, dank u wel voor uw sollicitatie.",
            "(Meneer|Mevrouw) {last} wil de afspraak verzetten.",
            "De klacht van (meneer|mevrouw) {last} staat nog open.",
            "Wilt u het dossier doorsturen naar (de heer|mevrouw) {last}?",
        ],
        "first": [
            "Hoi {first}, bedankt voor je snelle antwoord.",
            "{first} is tot vrijdag met vakantie, schrijf het team even.",
            "Kun je {first} vragen of de kamer vrij is?",
            "Dat heb ik al met {first} besproken.",
        ],
        "form": [
            "Klant: {full}\nBestelling: twee bureaustoelen\nStatus: open",
            "Naam: {last}, {first}\nAfdeling: inkoop",
            "Met vriendelijke groet\n{full}\nKlantenservice",
        ],
        "capitals": [
            "Passagier: {LAST} {first}",
            "DE REKENING VAN {FULL} IS GEBLOKKEERD",
        ],
        "lower": [
            "kun je {full} schrijven dat het pakket later komt",
            "{full} heeft nog niet betaald, wat moet ik doen",
            "herinner me eraan om morgen {first} te bellen",
        ],
    },
    "pl": {
        "full": [
            "Przygotuj odpowiedź dla {full:gen} w sprawie opóźnionej dostawy.",
            "Umowa została podpisana przez {full:acc} w imieniu najemcy.",
            "{full} (zadzwonił|zadzwoniła) dziś rano i prosi o zwrot pieniędzy.",
            "(Nasz nowy kolega|Nasza nowa koleżanka) {full} zaczyna w poniedziałek w księgowości.",
            "Podsumuj rozmowę między {full:ins} a radą zakładową.",
            "(Pacjent|Pacjentka) {full} przyjmuje lek od dwóch tygodni.",
            "Czy możesz sprawdzić, czy {full} (zapłacił|zapłaciła) fakturę za marzec?",
            "Rozmawiałem z {full:ins}, oferta nie jest wystarczająca.",
            "Według {full:gen} serwer nie działał już w południe.",
            "Napisz referencje dla {full:gen} po trzech latach pracy.",
        ],
        "title": [
            "(Szanowny Panie|Szanowna Pani) {last}, dziękujemy za zgłoszenie.",
            "(Pan|Pani) {last} chce przełożyć wizytę.",
            "Reklamacja (pana|pani) {last:gen} jest nadal otwarta.",
            "Proszę przekazać akta (panu|pani) {last:dat}.",
        ],
        "first": [
            "Cześć, tu {first}, dziękuję za szybką odpowiedź.",
            "{first} jest na urlopie do piątku, napisz do zespołu.",
            "Czy możesz zapytać {first:acc}, czy sala jest wolna?",
            "Rozmawiałem już o tym z {first:ins}.",
        ],
        "form": [
            "Klient: {full}\nZamówienie: dwa krzesła biurowe\nStatus: otwarte",
            "Nazwisko i imię: {last}, {first}\nDział: zakupy",
            "Z poważaniem\n{full}\nObsługa klienta",
        ],
        "capitals": [
            "Pasażer: {LAST} {first}",
            "KONTO {FULL:gen} JEST ZABLOKOWANE",
        ],
        "lower": [
            "czy możesz napisać do {full:gen}, że paczka przyjdzie później",
            "{full} jeszcze nie (zapłacił|zapłaciła), co mam zrobić",
            "przypomnij mi, żeby jutro zadzwonić do {first:gen}",
        ],
    },
}

WITHOUT_NAMES: Dict[str, List[str]] = {
    "en": [
        "The meeting is on Tuesday at ten in the small room.",
        "Please translate the following paragraph into simple language.",
        "The invoice for March was paid twice by mistake.",
        "Restart the server and check the log file.",
        "Can I return the coffee machine without the box?",
        "The manager approved the budget for the new project.",
        "Write a short text about healthy food for children.",
        "Open Settings, choose Privacy and switch off Sync.",
        "The Payroll team needs the list by Friday.",
        "How do I calculate the average of a column in a spreadsheet?",
        "Good morning, I have a question about my order.",
        "The doctor recommends two weeks of rest.",
        "Christmas falls on a Friday this year.",
        "The function returns an error when the list is empty.",
        "Our summer sale starts on the first of June.",
        "Thank you for your message. We will reply within two days.",
        "The train from [P:Vienna] to [P:Prague] is late.",
        "We order the paper from [O:Nordwerk].",
        "Our office in [P:Lisbon] closes at five.",
        "The supplier [O:Alvenia Logistics] has raised its prices.",
        "The data is stored in [P:Frankfurt].",
        "Compare the offers of [O:Kastor Bank] and [O:Sunfield Insurance].",
        "The conference takes place in [P:Barcelona] in October.",
        "[O:Meridia Software] has published a new version.",
        "The parcel is still in [P:Rotterdam].",
        "The study by the [O:University of Bologna] was published yesterday.",
    ],
    "de": [
        "Die Besprechung ist am Dienstag um zehn im kleinen Raum.",
        "Bitte übersetze den folgenden Absatz in einfache Sprache.",
        "Die Rechnung für März wurde versehentlich zweimal bezahlt.",
        "Starte den Server neu und prüfe die Protokolldatei.",
        "Kann ich die Kaffeemaschine ohne Karton zurückgeben?",
        "Die Leitung hat das Budget für das neue Projekt genehmigt.",
        "Schreibe einen kurzen Text über gesundes Essen für Kinder.",
        "Öffne Einstellungen, wähle Datenschutz und schalte Synchronisierung aus.",
        "Die Lohnbuchhaltung braucht die Liste bis Freitag.",
        "Wie berechne ich den Durchschnitt einer Spalte in einer Tabelle?",
        "Guten Morgen, ich habe eine Frage zu meiner Bestellung.",
        "Die Ärztin empfiehlt zwei Wochen Ruhe.",
        "Weihnachten fällt dieses Jahr auf einen Freitag.",
        "Die Funktion gibt einen Fehler zurück, wenn die Liste leer ist.",
        "Unser Sommerschlussverkauf beginnt am ersten Juni.",
        "Vielen Dank für Ihre Nachricht. Wir antworten innerhalb von zwei Tagen.",
        "Der Zug von [P:Wien] nach [P:Prag] hat Verspätung.",
        "Wir bestellen das Papier bei [O:Nordwerk].",
        "Unser Büro in [P:Lissabon] schließt um fünf.",
        "Der Lieferant [O:Alvenia Logistik] hat die Preise erhöht.",
        "Die Daten liegen in [P:Frankfurt].",
        "Vergleiche die Angebote der [O:Kastor Bank] und der [O:Sunfield Versicherung].",
        "Die Konferenz findet im Oktober in [P:Barcelona] statt.",
        "[O:Meridia Software] hat eine neue Version veröffentlicht.",
        "Das Paket ist noch in [P:Rotterdam].",
        "Die Studie der [O:Universität Bologna] wurde gestern veröffentlicht.",
    ],
    "fr": [
        "La réunion a lieu mardi à dix heures dans la petite salle.",
        "Traduis le paragraphe suivant en langage simple.",
        "La facture de mars a été payée deux fois par erreur.",
        "Redémarre le serveur et vérifie le fichier journal.",
        "Puis-je rendre la machine à café sans le carton ?",
        "La direction a approuvé le budget du nouveau projet.",
        "Écris un court texte sur l'alimentation saine des enfants.",
        "Ouvre Paramètres, choisis Confidentialité et désactive Synchronisation.",
        "Le service Paie a besoin de la liste avant vendredi.",
        "Comment calculer la moyenne d'une colonne dans un tableur ?",
        "Bonjour, j'ai une question sur ma commande.",
        "Le médecin recommande deux semaines de repos.",
        "Noël tombe un vendredi cette année.",
        "La fonction renvoie une erreur quand la liste est vide.",
        "Nos soldes d'été commencent le premier juin.",
        "Merci pour votre message. Nous répondrons sous deux jours.",
        "Le train de [P:Vienne] à [P:Prague] est en retard.",
        "Nous commandons le papier chez [O:Nordwerk].",
        "Notre bureau de [P:Lisbonne] ferme à cinq heures.",
        "Le fournisseur [O:Alvenia Logistique] a augmenté ses prix.",
        "Les données sont stockées à [P:Francfort].",
        "Compare les offres de [O:Kastor Banque] et de [O:Sunfield Assurances].",
        "La conférence a lieu à [P:Barcelone] en octobre.",
        "[O:Meridia Software] a publié une nouvelle version.",
        "Le colis est encore à [P:Rotterdam].",
        "L'étude de l'[O:Université de Bologne] a été publiée hier.",
    ],
    "es": [
        "La reunión es el martes a las diez en la sala pequeña.",
        "Traduce el siguiente párrafo a un lenguaje sencillo.",
        "La factura de marzo se pagó dos veces por error.",
        "Reinicia el servidor y revisa el archivo de registro.",
        "¿Puedo devolver la cafetera sin la caja?",
        "La dirección aprobó el presupuesto del nuevo proyecto.",
        "Escribe un texto corto sobre comida sana para niños.",
        "Abre Ajustes, elige Privacidad y desactiva Sincronización.",
        "El equipo de Nóminas necesita la lista antes del viernes.",
        "¿Cómo calculo la media de una columna en una hoja de cálculo?",
        "Buenos días, tengo una pregunta sobre mi pedido.",
        "La médica recomienda dos semanas de descanso.",
        "Este año la Navidad cae en viernes.",
        "La función devuelve un error cuando la lista está vacía.",
        "Nuestras rebajas de verano empiezan el uno de junio.",
        "Gracias por su mensaje. Responderemos en dos días.",
        "El tren de [P:Viena] a [P:Praga] llega tarde.",
        "Pedimos el papel a [O:Nordwerk].",
        "Nuestra oficina de [P:Lisboa] cierra a las cinco.",
        "El proveedor [O:Alvenia Logística] ha subido los precios.",
        "Los datos se guardan en [P:Fráncfort].",
        "Compara las ofertas de [O:Kastor Banco] y [O:Sunfield Seguros].",
        "La conferencia se celebra en [P:Barcelona] en octubre.",
        "[O:Meridia Software] ha publicado una nueva versión.",
        "El paquete sigue en [P:Róterdam].",
        "El estudio de la [O:Universidad de Bolonia] se publicó ayer.",
    ],
    "it": [
        "La riunione è martedì alle dieci nella sala piccola.",
        "Traduci il paragrafo seguente in un linguaggio semplice.",
        "La fattura di marzo è stata pagata due volte per errore.",
        "Riavvia il server e controlla il file di registro.",
        "Posso restituire la macchina del caffè senza la scatola?",
        "La direzione ha approvato il budget del nuovo progetto.",
        "Scrivi un breve testo sul cibo sano per i bambini.",
        "Apri Impostazioni, scegli Privacy e disattiva Sincronizzazione.",
        "L'ufficio Paghe ha bisogno dell'elenco entro venerdì.",
        "Come calcolo la media di una colonna in un foglio di calcolo?",
        "Buongiorno, ho una domanda sul mio ordine.",
        "La dottoressa consiglia due settimane di riposo.",
        "Quest'anno Natale cade di venerdì.",
        "La funzione restituisce un errore quando l'elenco è vuoto.",
        "I nostri saldi estivi iniziano il primo giugno.",
        "Grazie per il messaggio. Risponderemo entro due giorni.",
        "Il treno da [P:Vienna] a [P:Praga] è in ritardo.",
        "Ordiniamo la carta da [O:Nordwerk].",
        "Il nostro ufficio di [P:Lisbona] chiude alle cinque.",
        "Il fornitore [O:Alvenia Logistica] ha aumentato i prezzi.",
        "I dati sono conservati a [P:Francoforte].",
        "Confronta le offerte di [O:Kastor Banca] e [O:Sunfield Assicurazioni].",
        "La conferenza si tiene a [P:Barcellona] in ottobre.",
        "[O:Meridia Software] ha pubblicato una nuova versione.",
        "Il pacco è ancora a [P:Rotterdam].",
        "Lo studio dell'[O:Università di Bologna] è stato pubblicato ieri.",
    ],
    "nl": [
        "De vergadering is dinsdag om tien uur in de kleine zaal.",
        "Vertaal de volgende alinea in eenvoudige taal.",
        "De factuur van maart is per ongeluk twee keer betaald.",
        "Start de server opnieuw en controleer het logbestand.",
        "Kan ik het koffiezetapparaat zonder doos terugbrengen?",
        "De directie heeft het budget voor het nieuwe project goedgekeurd.",
        "Schrijf een korte tekst over gezond eten voor kinderen.",
        "Open Instellingen, kies Privacy en zet Synchronisatie uit.",
        "De afdeling Salarissen heeft de lijst voor vrijdag nodig.",
        "Hoe bereken ik het gemiddelde van een kolom in een rekenblad?",
        "Goedemorgen, ik heb een vraag over mijn bestelling.",
        "De arts raadt twee weken rust aan.",
        "Kerstmis valt dit jaar op een vrijdag.",
        "De functie geeft een fout als de lijst leeg is.",
        "Onze zomeruitverkoop begint op één juni.",
        "Bedankt voor uw bericht. We antwoorden binnen twee dagen.",
        "De trein van [P:Wenen] naar [P:Praag] is te laat.",
        "We bestellen het papier bij [O:Nordwerk].",
        "Ons kantoor in [P:Lissabon] sluit om vijf uur.",
        "De leverancier [O:Alvenia Logistiek] heeft de prijzen verhoogd.",
        "De gegevens staan in [P:Frankfurt].",
        "Vergelijk de aanbiedingen van [O:Kastor Bank] en [O:Sunfield Verzekeringen].",
        "De conferentie is in oktober in [P:Barcelona].",
        "[O:Meridia Software] heeft een nieuwe versie uitgebracht.",
        "Het pakket is nog in [P:Rotterdam].",
        "Het onderzoek van de [O:Universiteit van Bologna] is gisteren gepubliceerd.",
    ],
    "pl": [
        "Spotkanie jest we wtorek o dziesiątej w małej sali.",
        "Przetłumacz następujący akapit na prosty język.",
        "Faktura za marzec została przez pomyłkę zapłacona dwa razy.",
        "Uruchom serwer ponownie i sprawdź plik dziennika.",
        "Czy mogę zwrócić ekspres do kawy bez pudełka?",
        "Dyrekcja zatwierdziła budżet nowego projektu.",
        "Napisz krótki tekst o zdrowym jedzeniu dla dzieci.",
        "Otwórz Ustawienia, wybierz Prywatność i wyłącz Synchronizację.",
        "Dział Płac potrzebuje listy do piątku.",
        "Jak obliczyć średnią z kolumny w arkuszu kalkulacyjnym?",
        "Dzień dobry, mam pytanie o moje zamówienie.",
        "Lekarka zaleca dwa tygodnie odpoczynku.",
        "Boże Narodzenie wypada w tym roku w piątek.",
        "Funkcja zwraca błąd, gdy lista jest pusta.",
        "Nasza letnia wyprzedaż zaczyna się pierwszego czerwca.",
        "Dziękujemy za wiadomość. Odpowiemy w ciągu dwóch dni.",
        "Pociąg z [P:Wiednia] do [P:Pragi] jest opóźniony.",
        "Zamawiamy papier w firmie [O:Nordwerk].",
        "Nasze biuro w [P:Lizbonie] zamyka się o piątej.",
        "Dostawca [O:Alvenia Logistyka] podniósł ceny.",
        "Dane są przechowywane we [P:Frankfurcie].",
        "Porównaj oferty [O:Kastor Bank] i [O:Sunfield Ubezpieczenia].",
        "Konferencja odbędzie się w październiku w [P:Barcelonie].",
        "[O:Meridia Software] wydała nową wersję.",
        "Paczka jest jeszcze w [P:Rotterdamie].",
        "Badanie [O:Uniwersytetu Bolońskiego] opublikowano wczoraj.",
    ],
}

_MARK = re.compile(r"\{(?P<slot>\w+)(?::(?P<case>\w+))?\}|\((?P<m>[^()|]*)\|(?P<f>[^()|]*)\)|\[(?P<what>[OP]):(?P<other>[^\]]+)\]")


def _people(language: str) -> List[Dict[str, Any]]:
    """The names of a language, each with its forms by case (the same form where there are no cases)."""
    if language != "pl":
        return [
            {"gender": gender, "first": dict.fromkeys(CASES, first), "last": dict.fromkeys(CASES, last)}
            for gender, first, last in NAMES[language]
        ]
    people = []
    for line in _POLISH.strip().splitlines():
        gender, rest = line.split(" ", 1)
        forms = []
        for part in rest.split(" / "):
            words = [part[:-1]] * len(CASES) if part.endswith(".") else part.split()
            forms.append(dict(zip(CASES, words, strict=True)))
        people.append({"gender": gender, "first": forms[0], "last": forms[1]})
    return people


def _capitals(name: str) -> str:
    return name.upper().replace("ß", "SS")


def _fill(sentence: str, person: Dict[str, Any], lower: bool) -> Tuple[str, List[Tuple[int, int]], List[Tuple[int, int]]]:
    text, names, others, last = "", [], [], 0
    for mark in _MARK.finditer(sentence):
        text += sentence[last : mark.start()]
        last = mark.end()
        start = len(text)
        if mark["slot"]:
            case = mark["case"] or "nom"
            first, family = person["first"][case], person["last"][case]
            slot = mark["slot"]
            value = {"first": first, "last": family, "full": f"{first} {family}"}[slot.lower()]
            text += _capitals(value) if slot.isupper() else value.lower() if lower else value
            names.append((start, len(text)))
        elif mark["what"]:
            text += mark["other"]
            others.append((start, len(text)))
        else:
            text += mark["m"] if person["gender"] == "m" else mark["f"]
    text += sentence[last:]
    # "Schneider, Thomas" is one name.
    joined: List[Tuple[int, int]] = []
    for start, end in names:
        if joined and not any(map(str.isalnum, text[joined[-1][1] : start])):
            joined[-1] = (joined[-1][0], end)
        else:
            joined.append((start, end))
    return text, joined, others


def texts() -> List[Text]:
    """Every text of the test set, always in the same order."""
    out = []
    for language in LANGUAGES:
        people = _people(language)
        number = 0
        for kind in KINDS:
            for sentence in WITH_NAMES[language][kind]:
                for turn in range(FILLS):
                    person = people[(number + 5 * turn) % len(people)]
                    text, names, others = _fill(sentence, person, kind == "lower")
                    out.append(Text(f"{language}-{kind}-{number:02d}-{turn}", language, kind, text, names, others))
                number += 1
        for number, sentence in enumerate(WITHOUT_NAMES[language]):
            text, names, others = _fill(sentence, people[0], False)
            out.append(Text(f"{language}-none-{number:02d}", language, "none", text, names, others))
    return out


def sha256() -> str:
    return hashlib.sha256(json.dumps(texts(), ensure_ascii=False).encode("utf-8")).hexdigest()

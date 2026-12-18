# Marco legal: Unión Europea

> Se aplica a cualquier organización que trate datos personales en la Unión Europea. **No es asesoramiento jurídico.** Cotejado el 02/12/2026 en EUR-Lex/Cellar y en el texto oficial del Comité Europeo de Protección de Datos (EDPB).

## 1. Hashes, cadenas de bloques y datos personales

**Verificado. Reglamento (UE) 2016/679 (RGPD)** ([CELEX 32016R0679](https://eur-lex.europa.eu/legal-content/ES/TXT/?uri=CELEX:32016R0679)). Solo tiene correcciones de errores; no tiene actos modificativos adoptados.
- Art. 4.1: dato personal es «toda información sobre una persona física identificada o identificable», y lo es la persona «cuya identidad pueda determinarse, directa o indirectamente».
- Considerando 26: «Los datos personales seudonimizados, que cabría atribuir a una persona física mediante la utilización de información adicional, deben considerarse información sobre una persona física identificable».

**Verificado. Directrices 02/2025 del EDPB sobre el tratamiento de datos personales mediante tecnologías de cadena de bloques.** Es la [versión 2.0](https://www.edpb.europa.eu/system/files/2026-07/edpb_guidelines_202502_blockchain_v2_en.pdf), adoptada el 07/07/2026 tras consulta pública y solo disponible en inglés. Se dictan al amparo del art. 70.1.e del RGPD, que encarga al Comité emitir «directrices, recomendaciones y buenas prácticas».
- Apdo. 52: si se guarda en la cadena un hash con sal o con clave, «the hash will also be considered personal data». Además: «the use of unsalted or unkeyed hashes should, in general, not be considered sufficient to guarantee the necessary level of confidentiality protection for storing personal data on a public blockchain». Y, una vez borrada la clave o la sal, «the hash should not be linkable to the original data, provided that the algorithm has not been broken, the keys have not been compromised or leaked, and the salt was not leaked or poorly chosen».
- Apdo. 104: «It is therefore not advisable to register personal data in those forms [clear text, encrypted or hashed] on a blockchain. Instead, personal data in those forms should be stored off-chain».
- Apdo. 53: con un compromiso criptográfico calculado con un esquema que lo oculta todo («perfectly hiding»), una vez borrados los datos y su testigo, «It will be neither possible to recover nor to recognise the original personal data».
- Apdo. 54: si hace falta guardar algo en la cadena, mejor solo en una forma pensada «as a proof of existence (e.g. by use of a pointer, a cryptographic commitment or a hash generated from a keyed hash function, etc.)».
- Apdo. 49: «Public blockchains should only be employed if public access to the blockchain is necessary for at least one of the purposes of the processing».

**Interpretación y consecuencia de diseño (D6, R12).**
- **El hash de un documento con datos personales es dato personal** para quien guarda el documento. Un SHA-256 en bruto de un documento con contenido previsible no lo protege.
- **Datos personales indirectos.** Un documento que solo nombra cargos también puede contener datos personales cuando el órgano es pequeño: «la presidencia» identifica a una persona concreta de forma indirecta.
- **Qué se ancla en la cadena pública.** Solo compromisos: el hash del documento junto con un valor aleatorio secreto (por ejemplo, de 256 bits), o un HMAC con clave. El valor o la clave se guardan fuera de la cadena, con el documento. Para hacer efectivo un borrado, se destruye el valor secreto. Eso desvincula lo anclado siempre que el algoritmo siga siendo seguro y el valor no se haya filtrado ni esté mal elegido (apdo. 52).
- **OpenTimestamps.** No publica cada hash en la cadena. Publica una raíz que agrega muchos, y los servidores de calendario, que son de terceros, reciben el hash enviado.
  - **Verificado** (búsqueda en el texto de la versión 2.0, 02/12/2026). Las Directrices no tratan expresamente los servicios de sellado de tiempo, los servidores de calendario ni la agregación de hashes. En su texto no aparecen «timestamp», «calendar», «aggregat», «Merkle» ni «anchor».
  - **Verificado.** Las Directrices hablan de los terceros en general. Apdo. 95: «third parties in the blockchain ecosystem can process personal data unrelated with the primary processing purposes, such as communication metadata or encryption management data. The controller should assess the data involved in such related processing and take measures to guarantee the application of GDPR principles, in particular, by minimising such data […]».
  - **Verificado.** También tratan las medidas que protegen el dato original:
    - Apdo. 33, sobre el HMAC y otras funciones con clave: «putting only the function values obtained with a given secret key on-chain, while storing the original data off-chain».
    - Apdo. 34: «Cryptographic commitments can likewise be used as a measure to protect the confidentiality of the original data by putting only the commitment on-chain, while storing the original data off-chain».
  - **Interpretación.** A los servidores de calendario hay que enviarles solo compromisos, igual que a la cadena (D13). Así el tercero no recibe ningún dato personal ni su hash en bruto, que es la minimización del apdo. 95.
  - **NO VERIFICADO:** una valoración oficial de este caso concreto. Las Directrices no lo tratan, y no se ha buscado en otras fuentes.
- **La AEPD española.** Su nota técnica «Proof of concept: Blockchain and the right to erasure» (noviembre de 2024, [PDF](https://www.aepd.es/guias/Tech-note-blockchain.pdf)) no analiza el anclaje de compromisos. Recuerda que «technical impossibility cannot be invoked to justify non-compliance» y que «it must be demonstrated that there is no personal data in the Blockchain/table or in other data structures».

## 2. Firma electrónica

**Verificado. Reglamento (UE) n.º 910/2014 (eIDAS)**, versión consolidada a 18/10/2024 ([CELEX 02014R0910-20241018](https://eur-lex.europa.eu/legal-content/ES/TXT/?uri=CELEX:02014R0910-20241018)), que incluye el Reglamento (UE) 2024/1183.
- Art. 3.10: «"firma electrónica", los datos en formato electrónico anejos a otros datos electrónicos o asociados de manera lógica con ellos que utiliza el firmante para firmar».
- Art. 26.1: la firma avanzada debe:
  - «a) estar vinculada al firmante de manera única;
  - b) permitir la identificación del firmante;
  - c) haber sido creada utilizando datos de creación de la firma electrónica que el firmante puede utilizar, con un alto nivel de confianza, bajo su control exclusivo, y
  - d) estar vinculada con los datos firmados por la misma de modo tal que cualquier modificación ulterior de los mismos sea detectable».
- Art. 25.1: «No se denegarán efectos jurídicos ni admisibilidad como prueba en procedimientos judiciales a una firma electrónica por el mero hecho de ser una firma electrónica o porque no cumpla los requisitos de la firma electrónica cualificada».
- Art. 25.2: «Una firma electrónica cualificada tendrá un efecto jurídico equivalente al de una firma manuscrita».
- Art. 2.3: el Reglamento «no afecta al Derecho de la Unión o nacional relacionado con la celebración y validez de los contratos, otras obligaciones jurídicas o de procedimiento de índole formal o requisitos sectoriales de índole formal».

**Interpretación.**
- **Qué firma exige cada documento** lo dice, por el art. 2.3, el derecho nacional que se aplique a cada organización.
- **Firma con claves de la persona.** Una firma hecha con una clave de la persona, como una firma de commit con SSH o GPG, encaja con bastante probabilidad en la firma electrónica simple. Podría ser avanzada si se cumplen las letras a) a d): una clave por persona, vinculación documentada con su identidad y la clave en un dispositivo bajo su control exclusivo.
- **Passkey.** Una passkey (WebAuthn) sirve para autenticarse. Solo se acerca a una firma si el sistema la usa para firmar el hash del documento.
- No se ha encontrado ninguna fuente oficial que clasifique estos mecanismos (búsqueda en EUR-Lex y en la web de la AEPD el 02/12/2026). WebAuthn solo aparece en el Reglamento de Ejecución (UE) 2024/2979, como especificación para generar seudónimos en la cartera europea de identidad digital, no como firma.

**Verificado: actos de ejecución sobre la firma avanzada.** El art. 26.2 obliga a la Comisión a evaluar, «a más tardar el 21 de mayo de 2026», si hacen falta actos de ejecución con normas de referencia para las firmas avanzadas, y dice que «puede adoptar» esos actos. En EUR-Lex no hay ningún acto de ejecución basado en el art. 26.2 (consultas del 02/12/2026 y del 18/12/2026, esta en Cellar, con los actos basados en el Reglamento desde el 01/06/2025). La consolidada de 18/10/2024 sigue siendo la última el 18/12/2026. Hay uno relacionado, con otra base (arts. 27.5 y 37.5): el Reglamento de Ejecución (UE) 2026/248 ([CELEX 32026R0248](https://eur-lex.europa.eu/legal-content/ES/TXT/?uri=CELEX:32026R0248)), sobre los formatos de firma y sello avanzados que tiene que reconocer el sector público (XAdES, CAdES, PAdES y ASiC). Su art. 1.1 es aplicable desde el 23/02/2027.

**NO VERIFICADO: el resultado de la evaluación del art. 26.2.** A 18/12/2026 no consta publicada la evaluación que la Comisión tenía que hacer antes del 21/05/2026. Se buscó en Cellar (documentos COM y SWD de 2025 y 2026 sobre el Reglamento, la firma electrónica o los servicios de confianza), en «Have Your Say» (ninguna iniciativa sobre los arts. 26.2 o 36.2) y en las páginas de la Comisión sobre el Reglamento. No se pudieron consultar el registro de documentos de la Comisión ni el de comitología.

**NO VERIFICADO: un criterio de ENISA o de los supervisores nacionales.** A 18/12/2026 no consta ningún criterio publicado sobre si una firma con passkey (WebAuthn) o con claves SSH o GPG cumple el art. 26. Se buscó en la web de ENISA, en las preguntas frecuentes de servicios electrónicos de confianza del ministerio español competente ([digital.gob.es](https://digital.gob.es/digitalizacion/servicios/servicios-electronicos-confianza/preguntas-frecuentes)), que solo repiten la definición del art. 26, y con una búsqueda en la web de lo publicado por los supervisores de Alemania, Austria, Italia y Francia. Lo más cercano es el informe de ENISA «Digital Identity Standards» (julio de 2023, [PDF](https://www.enisa.europa.eu/sites/default/files/publications/Digital_Identity_Standards.pdf)), que describe normas y no da un criterio: de FIDO dice que «supports passwordless, strong authentication processes based in public key cryptographic mechanisms», y de la firma avanzada, que su requisito de identificación «is typically fulfilled using X.509 v3 public key certificates». La interpretación de arriba sigue sin respaldo oficial.

## 3. Sellos de tiempo y libros mayores electrónicos

**Verificado (eIDAS, versión citada).**
- Art. 3.33: un sello de tiempo electrónico son «datos en formato electrónico que vinculan otros datos en formato electrónico con un instante concreto, aportando la prueba de que estos últimos datos existían en ese instante».
- Art. 41.1: «No se denegarán efectos jurídicos ni admisibilidad como prueba en procedimientos judiciales a un sello de tiempo electrónico por el mero hecho de estar en formato electrónico o de no cumplir los requisitos de sello cualificado de tiempo electrónico».
- Art. 41.2: «Los sellos cualificados de tiempo electrónicos disfrutarán de una presunción de exactitud de la fecha y hora que indican y de la integridad de los datos a los que la fecha y hora estén vinculadas».
- Art. 3.52: «"libro mayor electrónico", secuencia de registros electrónicos de datos que garantiza la integridad de dichos registros y la exactitud de su orden cronológico».
- Art. 45 duodecies.1: no se denegarán efectos jurídicos ni admisibilidad como prueba a un libro mayor electrónico por no ser cualificado. Solo el cualificado goza de presunción (apartado 2). Según el art. 45 terdecies.1.a, el cualificado tiene que «estar creado y gestionado por uno o más prestadores cualificados de servicios de confianza».

**Interpretación y consecuencia de diseño.**
- **OpenTimestamps sobre Bitcoin** encaja en la definición de sello de tiempo del art. 3.33. Tiene el efecto mínimo del art. 41.1, pero no la presunción del 41.2. Si se impugna, la prueba de la fecha y la integridad la valora el tribunal según el derecho procesal nacional, normalmente con un perito.
- **Doble sellado.** Por eso la plataforma permite añadir, opcionalmente, un sello cualificado de un prestador de la lista de confianza (R12).

**Verificado.** Los requisitos técnicos del sello cualificado (art. 42.2) los desarrolla el Reglamento de Ejecución (UE) 2025/1929 de la Comisión, de 29 de septiembre de 2025 ([CELEX 32025R1929](https://eur-lex.europa.eu/legal-content/ES/TXT/?uri=CELEX:32025R1929)).

## 4. Base jurídica para registrar votos nominales

**Verificado (RGPD).** El art. 6.1 admite, entre otras bases:
- «c) el tratamiento es necesario para el cumplimiento de una obligación legal aplicable al responsable del tratamiento»;
- «f) el tratamiento es necesario para la satisfacción de intereses legítimos perseguidos por el responsable del tratamiento […]».

El art. 28.1 obliga a elegir un encargado del tratamiento «que ofrezca garantías suficientes».

**Interpretación.**
- **Qué base aplicar.** Depende del derecho nacional y del tipo de organización. Si una ley obliga a llevar un libro de actas, esa obligación cubre el acta. El sentido del voto de cada miembro puede apoyarse en el interés legítimo, por ejemplo cuando la ley exime de responsabilidad a quien votó en contra.
- **Qué necesita la organización.** Cada organización documenta su base, informa a sus miembros, fija plazos de conservación e incluye el tratamiento en su registro de actividades.
- **Si la plataforma la aloja un tercero,** la organización firma con él un contrato de encargo.

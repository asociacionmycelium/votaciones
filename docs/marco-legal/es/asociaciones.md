# Marco legal: asociaciones sin ánimo de lucro en España

> **Solo se aplica a las asociaciones españolas que se rigen por la Ley Orgánica 1/2002.** No se aplica a sociedades, cooperativas, fundaciones ni a entidades de otros países. Las asociaciones que actúan principalmente en una comunidad autónoma pueden tener además una ley autonómica. **No es asesoramiento jurídico.** Cotejado el 02/12/2026 en la legislación consolidada del BOE (API de datos abiertos) y en la web del Ministerio del Interior. Lo común a toda la UE está en [`../ue.md`](../ue.md).

## 1. Los estatutos mandan

**Verificado. Ley Orgánica 1/2002, reguladora del Derecho de Asociación.** Está vigente; su texto consolidado es [BOE-A-2002-5852](https://www.boe.es/buscar/act.php?id=BOE-A-2002-5852), actualizado el 18/12/2025.
- Art. 7.1.h: los estatutos deben regular «la forma de deliberar, adoptar y ejecutar sus acuerdos y las personas o cargos con facultad para certificarlos».
- Art. 11.2: «En cuanto a su régimen interno, las asociaciones habrán de ajustar su funcionamiento a lo establecido en sus propios Estatutos, siempre que no estén en contradicción con las normas de la presente Ley Orgánica y con las disposiciones reglamentarias que se dicten para la aplicación de la misma».
- Art. 2.5: «La organización interna y el funcionamiento de las asociaciones deben ser democráticos, con pleno respeto al pluralismo».
- Se ha buscado en todo el texto vigente: no hay reglas sobre reuniones telemáticas, voto electrónico ni acuerdos sin sesión. La ley ni lo exige ni lo prohíbe.

**Verificado: las normas COVID han caducado.**
- Real Decreto-ley 8/2020, art. 40 ([BOE-A-2020-3824](https://www.boe.es/buscar/act.php?id=BOE-A-2020-3824)): permitía, «aunque los estatutos no lo hubieran previsto», las sesiones por videoconferencia y los acuerdos por escrito y sin sesión, pero solo «hasta el 31 de diciembre de 2020».
- Real Decreto-ley 34/2020, art. 3 ([BOE-A-2020-14368](https://www.boe.es/buscar/act.php?id=BOE-A-2020-14368)): lo extendió a 2021. Los acuerdos por escrito y sin sesión de los órganos de administración de las asociaciones están en su apartado 4, que añadió el Real Decreto-ley 2/2021 ([BOE-A-2021-1130](https://www.boe.es/buscar/act.php?id=BOE-A-2021-1130)) con efectos desde el 27/01/2021: «Excepcionalmente durante el año 2021, aunque los estatutos no lo hubieran previsto […]».

**Verificado. Ministerio del Interior**, página [Inscripciones en el Registro Nacional de Asociaciones](https://www.interior.gob.es/opencms/es/servicios-al-ciudadano/tramites-y-gestiones/asociaciones/inscripciones-registrales-de-las-asociaciones/), leída el 02/12/2026 (la página no tiene fecha): «De acuerdo con el Real Decreto-ley 34/2020, de 17 de noviembre, las juntas o asambleas de asociados o de socios deberán reunirse de manera presencial, a no ser que se especifique en sus estatutos la posibilidad de realizar juntas o asambleas telemáticas».

**Consecuencia para la plataforma.**
- Una asociación solo puede usar las modalidades telemáticas o el procedimiento escrito sin sesión (R1) si sus estatutos lo prevén.
- Las garantías que pidan sus estatutos (identidad, integridad, derecho a oponerse al procedimiento escrito) son las que la configuración tiene que reflejar.

## 2. El libro de actas se guarda; al Registro solo van algunos acuerdos

**Verificado (Ley Orgánica 1/2002).**
- Art. 14.1: las asociaciones han de «recoger en un libro las actas de las reuniones de sus órganos de gobierno y representación».
- Art. 14.2: «Los asociados podrán acceder a toda la documentación que se relaciona en el apartado anterior, a través de los órganos de representación, […]».
- Art. 28.2.a: en el Registro se deposita «el acta fundacional y aquéllas en que consten acuerdos que modifiquen los extremos registrales o pretendan introducir nuevos datos en el Registro».

**Verificado. Real Decreto 949/2015, Reglamento del Registro Nacional de Asociaciones.** Está vigente; su texto consolidado es [BOE-A-2015-11429](https://www.boe.es/buscar/act.php?id=BOE-A-2015-11429), actualizado el 19/12/2025. El art. 34.2 enumera las inscripciones que se hacen a solicitud de la asociación:
- constitución;
- constitución de federaciones, confederaciones y uniones;
- transformación;
- modificación de estatutos;
- identidad de los titulares de la junta directiva;
- apertura y cierre de delegaciones;
- incorporación y separación de federaciones o entidades internacionales;
- fusión;
- disolución;
- delegaciones de asociaciones extranjeras.

**Consecuencia para la plataforma.**
- La plataforma lleva el libro de actas (R13) y da acceso a él a quien tenga derecho a consultarlo (R15).
- No tiene que presentar nada al Registro.
- Para un acuerdo que cambie datos registrales, como un cambio en la junta directiva, la asociación presenta aparte el acta o un certificado con los datos que pide el Real Decreto 949/2015, art. 52.1: identidad y domicilio de los titulares, cargos, fechas de nombramiento y cese, y firmas de entrantes y salientes. Ese documento no se genera en la plataforma.

## 3. Firma

**Verificado.**
- La Ley Orgánica 1/2002 solo exige firma para el acta fundacional (art. 6.1.d). Ni la ley ni el Reglamento del Registro dicen qué tipo de firma llevan las actas ordinarias. El Reglamento sí exige firmas en algunos documentos que se presentan: la de los titulares entrantes y salientes de la junta (art. 52.1.f) y la del presidente y el secretario en los estatutos modificados (arts. 46.2.b y 50.b).
- La Ley 39/2015, del Procedimiento Administrativo Común, está vigente; su texto consolidado es [BOE-A-2015-10565](https://www.boe.es/buscar/act.php?id=BOE-A-2015-10565), actualizado el 19/11/2026.
  - Art. 14.2: «estarán obligados a relacionarse a través de medios electrónicos con las Administraciones Públicas […] a) Las personas jurídicas».
  - Art. 10.2.a, entre los sistemas de firma válidos: «Sistemas de firma electrónica cualificada y avanzada basados en certificados electrónicos cualificados de firma electrónica expedidos por prestadores incluidos en la "Lista de confianza de prestadores de servicios de certificación"».
  - La letra c) admite otros sistemas que la Administración considere válidos.
- La Ley 6/2020 ([BOE-A-2020-14046](https://www.boe.es/buscar/act.php?id=BOE-A-2020-14046)), en su art. 3.2, remite a la Ley de Enjuiciamiento Civil, art. 326 ([BOE-A-2000-323](https://www.boe.es/buscar/act.php?id=BOE-A-2000-323)):
  - Con un servicio de confianza no cualificado, si se impugna el documento, quien lo presenta «podrá pedir el cotejo pericial de letras o proponer cualquier otro medio de prueba», y si no se deduce su autenticidad, «el tribunal lo valorará conforme a las reglas de la sana crítica» (apartados 2 y 3).
  - Con uno cualificado, «se presumirá que el documento reúne la característica cuestionada», si el prestador figuraba en la lista de confianza (apartado 4).

**Interpretación.** Para las actas ordinarias rigen los estatutos.

**Verificado (sede electrónica del Ministerio del Interior, leída el 02/12/2026).** Los trámites del Registro Nacional de Asociaciones piden «Nivel de acceso requerido: 3» y admiten el acceso de persona jurídica. El acceso pasa por la pasarela Cl@ve, que ofrece Cl@ve Móvil, DNIe o cualquier certificado cualificado y Cl@ve permanente. Qué firma se pide dentro del trámite: **NO VERIFICADO**.

**Consecuencia para la plataforma.**
- Las actas pueden firmarse dentro de la plataforma con firma simple o avanzada, si los estatutos lo permiten.
- Lo que la asociación presenta ante la Administración lo firma fuera, con un certificado cualificado.

## 4. El acta de un acuerdo sin sesión

**Verificado.** El Reglamento del Registro Mercantil (Real Decreto 1784/1996, [BOE-A-1996-17533](https://www.boe.es/buscar/act.php?id=BOE-A-1996-17533)) regula en su art. 100 el acta de los acuerdos adoptados por escrito y sin sesión.
- Apartado 1: se expresan «el nombre de los socios o, en su caso, de los administradores, y el sistema seguido para formar la voluntad del órgano social de que se trate, con indicación del voto emitido por cada uno de ellos», y el acuerdo se considera adoptado «en la fecha de recepción del último de los votos emitidos».
- Apartado 2: «Si se tratare de acuerdos del órgano de administración adoptados por escrito y sin sesión, se expresará, además, que ningún miembro del mismo se ha opuesto a este procedimiento».

**Interpretación.** Se dicta para las sociedades mercantiles. A los órganos de las asociaciones solo les alcanzó por remisión de las normas COVID: desde el 18/03/2020 hasta el 31/12/2020 y desde el 27/01/2021 durante 2021. Para una asociación no es obligatorio, pero es un buen modelo. Por eso la plataforma lo usa como contenido mínimo por defecto del acta de un acuerdo sin sesión (R13).

## Ejemplo de aplicación
El análisis aplicado a los estatutos concretos de una asociación está en el repositorio `documentos` de la Asociación Mycelium: [votación electrónica y libro de actas](https://github.com/asociacionmycelium/documentos/blob/main/analisis/votacion-electronica-y-actas.md).

# Escenario de referencia: un acuerdo de prueba

Un acuerdo ficticio, con el resultado esperado en cada paso. Sirve para dos cosas:
- como **especificación**: lo que tienen que poder expresar el modelo de reglas (#3) y el adaptador de la herramienta de deliberación (#4);
- como **test de extremo a extremo**, cuando haya código.

La organización, el órgano, las personas y el asunto son inventados. Los valores de la configuración son de ejemplo: se han elegido para ejercitar las opciones de los requisitos, y cada organización pone los suyos. La configuración está escrita con el [modelo de reglas](../modelo-de-reglas/README.md) en [`junta-de-prueba-a.yaml`](../modelo-de-reglas/ejemplos/junta-de-prueba-a.yaml) y [`junta-de-prueba-b.yaml`](../modelo-de-reglas/ejemplos/junta-de-prueba-b.yaml).

## 1. Organización y órgano

- **Organización:** Asociación de Ejemplo.
- **Órgano:** Junta de prueba. Tiene un órgano superior, la Asamblea de prueba, al que se pueden elevar asuntos.

| Miembro | Cargo | Voto |
|---|---|---|
| M1 | Presidencia | sí |
| M2 | Secretaría | sí |
| M3 | Tesorería | sí |

Cada miembro se autentica con su propia credencial (R10). No hay nombres: los tests usan identidades generadas.

## 2. Configuración de la Junta de prueba

| Req. | Parámetro | Valor de ejemplo |
|---|---|---|
| R1 | Modalidades | Sesión telemática y procedimiento escrito sin sesión |
| R1 | Quién puede oponerse al procedimiento escrito | Cualquier miembro con derecho a voto en el asunto |
| R1 | Plazo para oponerse | Hasta que se abre la votación (fin de la deliberación) |
| R1 | Efecto de la oposición | El procedimiento escrito termina sin votación y el asunto pasa a sesión |
| R2 | Convocatoria de sesión | 72 horas de antelación, por medios electrónicos |
| R3 | Quórum | Más de la mitad de los miembros con derecho a voto en el asunto |
| R3 | Quórum en el procedimiento escrito | Cuenta quien emite un voto, también la abstención |
| R4 | Mayoría | Simple: más votos a favor que en contra. Las abstenciones no cuentan como votos a favor ni en contra |
| R5 | Conflicto de intereses | Quien lo declara queda fuera de la deliberación y de la votación, y no cuenta para el quórum ni para la mayoría |
| R5 | Si todos los miembros están afectados | El asunto se eleva a la Asamblea de prueba |
| R6 | Empate (configuración A) | Se repite la votación una vez. Si persiste, el asunto se eleva a la Asamblea de prueba |
| R6 | Empate (configuración B) | Voto de calidad de la Presidencia. Si no puede darlo (se abstiene o está excluida), se rechaza la propuesta |
| R7 | Tipo de voto | Nominal. Opciones: a favor, en contra, abstención |
| R8 | Delegación de voto | No se permite |
| R9 | Acta | La levanta la Secretaría y la visa la Presidencia, con firma electrónica |
| R10 | Quién da fe del alta y la baja de las credenciales | La Secretaría |

Qué campo de la configuración decide cada variante del apartado 4:

| Variante | Campos que deciden el resultado |
|---|---|
| V1 | `quorum` (`base`, `minimo`, `asistentes_en_procedimiento_escrito`), `mayoria` |
| V2 | `modalidades.procedimiento_escrito.oposicion` (`quien`, `minimo`, `efecto`) |
| V2b | `oposicion.plazo` |
| V3 | `conflicto_de_intereses` (`excluye_de`, `cuenta_para_quorum`, `cuenta_para_mayoria`), `oposicion.quien` |
| V4, configuración A | `empate`: `repetir` y después `elevar` |
| V4, configuración B | `empate`: `voto_de_calidad` |
| V4b | `quorum.asistentes_en_procedimiento_escrito`, `mayoria.base` |
| V5 | `conflicto_de_intereses.si_todos_afectados` |

## 3. El asunto

- **Asunto A-1**, de tipo «acuerdo»: contratar un servicio de alojamiento para la web de la asociación.
- **Calendario del procedimiento escrito**, en días desde la apertura:
  - **día 0:** se abre el procedimiento;
  - **días 0 a 3:** deliberación y plazo de oposición;
  - **días 3 a 5:** votación, sobre la última versión de la propuesta.
- La propuesta empieza en la versión **v1**. Durante la deliberación puede pasar a **v2**. Se vota solo la versión vigente al abrir la votación, y el registro guarda las dos (R11).

## 4. Variantes y resultado esperado

Cada variante parte de lo mismo: el día 0, M1 abre el asunto A-1 por procedimiento escrito con la propuesta v1. Todas usan la configuración A del empate, salvo que se diga otra cosa.

### V1. Sin oposición: el acuerdo se adopta

| Día | Evento | Resultado esperado |
|---|---|---|
| 0 | M1 abre A-1 con v1 | Entradas en el registro: apertura y v1 |
| 1 | M2 propone una enmienda | Entrada: comentario con enmienda |
| 2 | M1 publica v2 con la enmienda | Entrada: v2. v1 se conserva |
| 3 | Se cierra la deliberación sin oposiciones | Se abre la votación sobre v2 |
| 3–5 | M1 a favor, M2 a favor, M3 en contra | Una entrada firmada por cada voto (R11) |
| 5 | Cierre | Quórum: 3 de 3 (hacía falta más de 1,5). Mayoría: 2 a favor y 1 en contra. **Acuerdo adoptado** |

Se genera el borrador del acta (apartado 5).

### V2. Un miembro se opone: el asunto pasa a sesión

| Día | Evento | Resultado esperado |
|---|---|---|
| 1 | M3 se opone al procedimiento escrito | Entrada: oposición. El procedimiento escrito termina sin votación |
| 2 | M1 intenta votar | Se rechaza: no hay votación abierta |
| — | — | El asunto queda pendiente de sesión, con la convocatoria según R2 |

**Caso límite V2b:** M3 se opone el día 4, con la votación ya abierta. Se rechaza por estar fuera de plazo y la votación sigue. Con otro valor de «Plazo para oponerse» (por ejemplo, hasta el cierre de la votación), la oposición sí tendría efecto.

### V3. Conflicto de intereses

M3 tiene un vínculo con el proveedor del servicio.

| Día | Evento | Resultado esperado |
|---|---|---|
| 0 | M3 declara un conflicto de intereses en A-1 | Entrada: declaración. M3 queda fuera de A-1. La base pasa a ser M1 y M2 |
| 1 | M3 intenta comentar | Se rechaza: está fuera de la deliberación |
| 1 | M3 intenta oponerse al procedimiento escrito | Se rechaza: solo pueden oponerse los miembros con derecho a voto en el asunto (R1) |
| 3–5 | M1 a favor, M2 a favor | Quórum: 2 de 2 (hacía falta más de 1). Mayoría: 2 a 0. **Acuerdo adoptado** |
| 4 | M3 intenta votar | Se rechaza: está excluido |

El acta deja constancia de la exclusión de M3 (R13).

### V4. Empate

Igual que V3: M3 está excluido y la base es M1 y M2.

| Día | Evento | Configuración A: repetir y elevar | Configuración B: voto de calidad |
|---|---|---|---|
| 3–5 | M1 a favor, M2 en contra | Empate 1 a 1. Se abre una segunda votación sobre la misma versión | Empate 1 a 1. Decide el voto de M1 (Presidencia): **acuerdo adoptado** |
| 5–7 | Segunda votación: M1 a favor, M2 en contra | El empate persiste. **No hay acuerdo**: el asunto se eleva a la Asamblea de prueba | — |

**Caso límite V4b:** M1 a favor y M2 se abstiene. Quórum: 2 de 2, porque la abstención cuenta (R3). Mayoría: 1 a 0. **Acuerdo adoptado.** No es un empate.

### V5. Todos los miembros están afectados

| Día | Evento | Resultado esperado |
|---|---|---|
| 0 | M1, M2 y M3 declaran un conflicto de intereses en A-1 | La base queda vacía. El procedimiento termina sin votación y el asunto se eleva a la Asamblea de prueba (R5) |

## 5. Acta esperada de V1

Es un borrador generado al cierre (R13). Los valores entre `<>` los pone la plataforma.

```
Acta del acuerdo A-1 · Junta de prueba · Asociación de Ejemplo

Sistema seguido: procedimiento escrito y sin sesión. Ningún miembro se opuso
  al procedimiento dentro del plazo (días 0 a 3).
Asunto: contratar un servicio de alojamiento para la web de la asociación.
Propuesta votada: versión v2 <identificador de la versión en el registro>.
Votos (nominal):
  M1, Presidencia: a favor
  M2, Secretaría: a favor
  M3, Tesorería: en contra
Exclusiones por conflicto de intereses: ninguna.
Quórum: 3 de 3 miembros con derecho a voto.
Resultado: acuerdo adoptado por mayoría (2 a favor, 1 en contra).
Fecha del último voto: <fecha y hora>.
Levanta el acta: la Secretaría (M2). Visto bueno: la Presidencia (M1).
Integridad: <raíz del registro del asunto> · <referencia del sello (R12)>.
```

Quien tenga el acta y la exportación del registro tiene que poder comprobar, sin la plataforma, que el acta coincide con lo sellado (R14).

## 6. Lo que el escenario pide a los requisitos

Para expresar estas variantes como configuración, `docs/requisitos.md` tiene que recoger estas opciones:
- **R1:** el plazo para oponerse al procedimiento escrito, y si quien está excluido por conflicto puede oponerse.
- **R3:** cómo se mide el quórum en el procedimiento escrito, donde nadie «asiste».
- **R5:** qué pasa si todos los miembros están afectados.
- **R6:** reglas encadenadas, por ejemplo repetir un número de veces y, si el empate persiste, aplicar otra regla. También si la repetición se hace en el mismo procedimiento o en el siguiente.

# Prueba de uso: alguien que no conoce las páginas

Este guion sirve para comprobar que una persona sin contexto usa las dos páginas sin ayuda: la que firma, en la instancia, y la de verificación sin conexión (`verificar.html`). No prueba la seguridad ni la verificación: eso lo hacen los tests, la prueba en navegador del CI y la validación de cada versión (D36).

Lo que se busca es dónde se atasca, qué no entiende y qué entiende mal. Cada hallazgo se apunta y se arregla después de la prueba, no durante ella.

## Lo que hace falta

- **Una instancia de prueba**, con un origen HTTPS, porque las passkeys lo necesitan.
- **Un órgano propio para la prueba**, que no sea el de la validación automática. Sus reglas pueden ser una copia de [`junta-de-prueba-rapida.yaml`](../crates/servidor/ejemplos/junta-de-prueba-rapida.yaml) con otro `organo.id`. Tiene plazos mínimos de un minuto y tres cargos: presidencia, secretaría y tesorería. La secretaría levanta el acta y da fe de las passkeys.
- **Quien opera la instancia**, con su passkey en `operadores` de la configuración. Es una passkey aparte de las que usa como miembro.
- **Datos inventados.** Los seudónimos no llevan el nombre real ni el cargo de nadie. La propuesta es inventada.
- **Dos dispositivos o dos perfiles del navegador** para quien observa, porque en la tarea 5 hace de un miembro que ha perdido su passkey.

## Los papeles

| Quién | Qué hace |
|---|---|
| La persona que prueba | El cargo que más pasos tiene: en las reglas de ejemplo, la secretaría. Vota, levanta el acta y da fe de una passkey |
| Quien observa | Opera la instancia, hace los otros dos cargos (presidencia y tesorería) y apunta lo que pasa. No explica nada |

A la persona que prueba solo se le da esto:
- el enlace a la página que firma, `https://<instancia>/firmar?organo=<órgano>`;
- la [guía de los miembros](guia-de-miembros.md) y las guías cortas de sus papeles: [quien vota](papeles/vota.md), [el acta](papeles/acta.md) y [quien da fe](papeles/da-fe.md);
- cada tarea, cuando le toca, con la frase de la tabla de abajo.

Si pregunta, se le contesta «haz lo que harías si no estuviera yo». Solo se le ayuda si lleva varios minutos atascada, y entonces se apunta como «con ayuda».

## Antes de empezar

1. Quien observa crea sus dos passkeys de miembro y prepara el borrador de la constitución con los tres miembros cuando llegue el enlace de la persona que prueba.
2. Pide a la persona que prueba que abra el enlace **en el dispositivo donde va a tener la passkey**, preferiblemente su móvil.
3. Pon en marcha un cronómetro por tarea.

## Las tareas

Cada tarea se dice como se le diría a un miembro de verdad, sin nombrar botones ni secciones. La columna «El camino» es para quien observa: sirve para saber si va bien.

| # | Lo que se le dice | El camino |
|---|---|---|
| 1 | «Crea tu passkey y mándame el enlace para que te ponga en la constitución.» | «¿Es tu primera vez? Crea tu passkey» → seudónimo → «Crear la passkey» → «Copiar el enlace» o «Compartir» |
| 2 | «Ya está el borrador de la constitución. Fírmalo.» | «Entrar con mi passkey» → «Constituir el órgano» → «Preparar mi firma» → «Firmar con mi passkey» |
| 3 | «He abierto un asunto. Cuando se abra la votación, vota lo que quieras.» | Entra → «Abrir un asunto o firmar en él» → el identificador que le das → «Ir al asunto» → «Votar» → su voto → «Ver lo que vas a firmar» → «Firmar con mi passkey» |
| 4 | «La votación ha terminado. Te toca el acta.» | Entra → el asunto → «Firmar el acta» → «quien la levanta» → firma |
| 5 | «He perdido mi passkey. Te mando un enlace con la nueva: dame de alta.» | Abre el enlace → «Alta de la passkey de otro miembro» → lo comprueba contigo por otra vía → «Preparar el alta» → te manda el enlace → cuando se lo devuelves firmado, lo abre, firma y pulsa «Enviar a la instancia» |
| 6 | «Guarda una copia del asunto y comprueba que todo está bien.» | «Guardar una copia» → descarga los ficheros → abre `verificar.html` → los elige o los suelta → lee el resultado |
| 7 | Opcional: «¿Cómo sabes que la página que usas es la publicada?» | «Cómo comprobar que esta página es la publicada» |

Las fechas del asunto las pone quien lo abre. Pon una deliberación y una votación más largas que el mínimo, por ejemplo 10 y 30 minutos, para que la persona que prueba no se quede sin votar. Cuando termine la votación, la instancia escribe el acta. Quien observa la visa después de la tarea 4.

En la tarea 5, quien observa hace de tesorería desde el otro dispositivo o perfil, sin su passkey: crea una nueva en «¿Es tu primera vez? Crea tu passkey» y manda el enlace. Cuando le llega el enlace del alta, lo abre allí, pulsa «Preparar mi firma», firma con la passkey nueva y devuelve el enlace que le da.

## La hoja de observación

Una fila por tarea. No se apunta ningún dato personal: ni nombres, ni capturas con el seudónimo de alguien real, ni la dirección de la instancia.

| # | Sin ayuda / con ayuda / no la hizo | Tiempo | Dónde dudó o se equivocó | Lo que dijo |
|---|---|---|---|---|
| 1 | | | | |
| 2 | | | | |
| 3 | | | | |
| 4 | | | | |
| 5 | | | | |
| 6 | | | | |
| 7 | | | | |

Al final, tres preguntas:
1. «¿Qué crees que dice el resultado de la verificación?»
2. «¿Qué harías si dijera que algo no cuadra?»
3. «¿Qué te ha sobrado o te ha faltado?»
4. «¿Las guías de tus papeles te han servido? ¿Qué no has entendido?»

## Después

- Cada hallazgo va a la issue de la experiencia de uso o a una issue nueva, con la tarea y lo que pasó, sin datos personales.
- Lo que se cambie en una página cambia su hash: se construye, se hace commit de `interfaz/SHA256SUMS` y sale en una versión nueva (D30, D31, D36).
- Si la persona entendió el resultado de la verificación sin ayuda, se cumple el criterio de la prueba.

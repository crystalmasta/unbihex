// The text of the "server does not answer" notice (status.server_down): the home
// banner and the toast say the same.
export function serverDownText(down) {
  return down.pool ? "Ни один сервер автовыбора не отвечает" : `Сервер «${down.server_name}» не отвечает`;
}

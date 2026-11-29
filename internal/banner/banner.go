package banner

const art = `                   __
  ______________ _/ /____  _____
 / ___/ ___/ __ ` + "`" + `/ __/ _ \/ ___/
/ /__/ /  / /_/ / /_/  __/ /
\___/_/   \__,_/\__/\___/_/`

const tagline = "github.com/fecailabs"

func Render(version string, color bool) string {
	if color {
		return "\n\x1b[31;1m" + art + "\x1b[0m  \x1b[90mv" + version + "\x1b[0m\n\n\t\t\x1b[90m" + tagline + "\x1b[0m\n"
	}
	return "\n" + art + "  v" + version + "\n\n\t\t" + tagline + "\n"
}

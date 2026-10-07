package pack

// registered holds the packs compiled into this binary. A pack adds itself
// from the command that builds the service, so this package imports none.
var registered []Pack

// Register adds a pack. It is called at start-up, before anything runs.
func Register(p Pack) {
	for _, have := range registered {
		if have.Name() == p.Name() {
			return
		}
	}
	registered = append(registered, p)
}

// All returns the registered packs.
func All() []Pack { return registered }

// FindQuestion returns a question by name, from whichever pack has it.
func FindQuestion(name string) (Question, bool) {
	for _, p := range registered {
		for _, q := range p.Questions() {
			if q.Name() == name {
				return q, true
			}
		}
	}
	return nil, false
}

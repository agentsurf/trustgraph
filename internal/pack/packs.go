package pack

import "fmt"

// registered holds the packs compiled into this binary. A pack adds itself
// from the command that builds the service, so this package imports none.
var registered []Pack

// ConsequenceKinds are what may oblige someone to look at an answer.
var ConsequenceKinds = []string{"investigation", "alert", "report", "pack"}

// Register adds a pack. It is called at start-up, before anything runs. A
// pack with a question that has no consequence is refused: a question
// nobody is obliged to look at does not ship.
func Register(p Pack) error {
	for _, have := range registered {
		if have.Name() == p.Name() {
			return nil
		}
	}
	for _, q := range p.Questions() {
		c := q.Consequence()
		known := false
		for _, k := range ConsequenceKinds {
			known = known || k == c.Kind
		}
		switch {
		case q.Name() == "":
			return fmt.Errorf("pack %s has a question with no name", p.Name())
		case !known || c.Description == "":
			return fmt.Errorf("pack %s: question %q has no consequence; give it a kind (%v) and say who acts on the answer", p.Name(), q.Name(), ConsequenceKinds)
		}
		if _, taken := FindQuestion(q.Name()); taken {
			return fmt.Errorf("pack %s: a question named %q is already registered", p.Name(), q.Name())
		}
	}
	registered = append(registered, p)
	return nil
}

// MustRegister registers the packs a binary is built with.
func MustRegister(packs ...Pack) {
	for _, p := range packs {
		if err := Register(p); err != nil {
			panic(err)
		}
	}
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

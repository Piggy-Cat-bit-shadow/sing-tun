package tun

import E "github.com/sagernet/sing/common/exceptions"

// optionUpdateUndo is the rollback stack of one native option update. A successful UpdateOptions
// discards it; a failure runs the actions in reverse so the previous configuration stays true in
// both the kernel and the cached options, which is what lets a same-value retry replay the whole
// transition instead of asking for a diff against a target that never fully took effect.
type optionUpdateUndo struct {
	actions []func() error
}

func (u *optionUpdateUndo) push(action func() error) {
	if action != nil {
		u.actions = append(u.actions, action)
	}
}

func (u *optionUpdateUndo) rollback(cause error) error {
	var rollbackErr error
	for index := len(u.actions) - 1; index >= 0; index-- {
		if err := u.actions[index](); err != nil {
			rollbackErr = E.Errors(rollbackErr, err)
		}
	}
	if rollbackErr == nil {
		return cause
	}
	return E.Errors(cause, rollbackErr)
}

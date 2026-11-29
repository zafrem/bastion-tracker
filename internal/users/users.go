// Package users provides a thread-safe store for Tracker's admin user
// management. It is seeded from configuration at startup; changes made at run
// time are saved when persistence is on, and otherwise reset on restart.
package users

import (
	"crypto/subtle"
	"errors"
	"log"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/zafrem/bastion-tracker/internal/config"
)

// Sentinel errors returned by the Manager. Handlers map these to HTTP statuses.
var (
	ErrNotFound      = errors.New("user not found")
	ErrExists        = errors.New("user already exists")
	ErrInvalidRole   = errors.New("invalid role: must be admin, operator or viewer")
	ErrEmptyName     = errors.New("user name must not be empty")
	ErrEmptyPassword = errors.New("password must not be empty")
	ErrLastAdmin     = errors.New("cannot remove or demote the last admin")
)

// validRole reports whether role is one Tracker recognises (mirrors auth.RoleLevel).
func validRole(role string) bool {
	switch role {
	case "admin", "operator", "viewer":
		return true
	}
	return false
}

// User is the public, password-free view of a managed user.
type User struct {
	Name      string    `json:"name"`
	Role      string    `json:"role"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// record is the internal representation, including the credential.
type record struct {
	name string
	role string
	// secret holds either a bcrypt hash (managed/created users) or, for seed
	// users from config, possibly a plain-text password (PoC mode). hashed
	// distinguishes the two so Verify uses the right comparison.
	secret    string
	hashed    bool
	createdAt time.Time
	updatedAt time.Time
}

func (r *record) toUser() User {
	return User{Name: r.name, Role: r.role, CreatedAt: r.createdAt, UpdatedAt: r.updatedAt}
}

// Manager is a concurrency-safe collection of users.
type Manager struct {
	mu       sync.RWMutex
	users    map[string]*record
	observer func(name string, saved *Saved)
	saving   sync.Mutex // so that the observer hears of changes in order
}

// Saved is a user as it is stored between runs. The password is only ever a bcrypt hash.
type Saved struct {
	Name      string    `json:"name"`
	Role      string    `json:"role"`
	Hash      string    `json:"hash"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// SetObserver is told of every change made at run time; saved is nil when the user was deleted. Set it before the
// manager is in use.
func (m *Manager) SetObserver(o func(name string, saved *Saved)) { m.observer = o }

// Restore applies a change saved earlier on top of the configured users; nil removes the user.
func (m *Manager) Restore(name string, saved *Saved) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if saved == nil {
		delete(m.users, name)
		return
	}
	m.users[name] = &record{name: name, role: saved.Role, secret: saved.Hash, hashed: true,
		createdAt: saved.CreatedAt, updatedAt: saved.UpdatedAt}
}

// notify reports a user's present state after a change that succeeded. A configured plain-text password is
// hashed first.
func (m *Manager) notify(name string, failed *error) {
	if m.observer == nil || *failed != nil {
		return
	}
	m.saving.Lock()
	defer m.saving.Unlock()
	m.mu.RLock()
	var r record
	held, ok := m.users[name]
	if ok {
		r = *held
	}
	m.mu.RUnlock()
	if !ok {
		m.observer(name, nil)
		return
	}
	hash := r.secret
	if !r.hashed {
		h, err := bcrypt.GenerateFromPassword([]byte(r.secret), bcrypt.DefaultCost)
		if err != nil {
			log.Printf("[users] a change to a user was not saved: %v", err)
			return
		}
		hash = string(h)
	}
	m.observer(name, &Saved{Name: r.name, Role: r.role, Hash: hash, CreatedAt: r.createdAt, UpdatedAt: r.updatedAt})
}

// New builds a Manager seeded from the configured user list. Entries with an
// empty name are skipped.
func New(seed []config.UserConfig) *Manager {
	m := &Manager{users: make(map[string]*record)}
	now := time.Now()
	for _, u := range seed {
		if u.Name == "" {
			continue
		}
		m.users[u.Name] = &record{
			name:      u.Name,
			role:      u.Role,
			secret:    u.Password,
			hashed:    strings.HasPrefix(u.Password, "$2"),
			createdAt: now,
			updatedAt: now,
		}
	}
	return m
}

// List returns all users (password-free), sorted by name.
func (m *Manager) List() []User {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]User, 0, len(m.users))
	for _, r := range m.users {
		out = append(out, r.toUser())
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Get returns a single user, or ErrNotFound.
func (m *Manager) Get(name string) (User, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	r, ok := m.users[name]
	if !ok {
		return User{}, ErrNotFound
	}
	return r.toUser(), nil
}

// Verify checks a name/password pair and returns the user's role on success.
// It accepts both bcrypt hashes and (for PoC seed users) plain-text passwords.
func (m *Manager) Verify(name, password string) (role string, ok bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	r, found := m.users[name]
	if !found {
		return "", false
	}
	if r.hashed {
		if bcrypt.CompareHashAndPassword([]byte(r.secret), []byte(password)) == nil {
			return r.role, true
		}
		return "", false
	}
	if subtle.ConstantTimeCompare([]byte(r.secret), []byte(password)) == 1 {
		return r.role, true
	}
	return "", false
}

// Create adds a new user with a bcrypt-hashed password.
func (m *Manager) Create(name, password, role string) (_ User, err error) {
	if strings.TrimSpace(name) == "" {
		return User{}, ErrEmptyName
	}
	if password == "" {
		return User{}, ErrEmptyPassword
	}
	if !validRole(role) {
		return User{}, ErrInvalidRole
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return User{}, err
	}
	defer m.notify(name, &err) // runs after the lock is released
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.users[name]; exists {
		return User{}, ErrExists
	}
	now := time.Now()
	r := &record{name: name, role: role, secret: string(hash), hashed: true, createdAt: now, updatedAt: now}
	m.users[name] = r
	return r.toUser(), nil
}

// UpdateRole changes a user's role. Demoting the last admin is refused.
func (m *Manager) UpdateRole(name, role string) (_ User, err error) {
	if !validRole(role) {
		return User{}, ErrInvalidRole
	}
	defer m.notify(name, &err)
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.users[name]
	if !ok {
		return User{}, ErrNotFound
	}
	if r.role == "admin" && role != "admin" && m.adminCountLocked() <= 1 {
		return User{}, ErrLastAdmin
	}
	r.role = role
	r.updatedAt = time.Now()
	return r.toUser(), nil
}

// SetPassword replaces a user's password with a fresh bcrypt hash.
func (m *Manager) SetPassword(name, password string) (err error) {
	if password == "" {
		return ErrEmptyPassword
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return err
	}
	defer m.notify(name, &err)
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.users[name]
	if !ok {
		return ErrNotFound
	}
	r.secret = string(hash)
	r.hashed = true
	r.updatedAt = time.Now()
	return nil
}

// Delete removes a user. Removing the last admin is refused to avoid lockout.
func (m *Manager) Delete(name string) (err error) {
	defer m.notify(name, &err)
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.users[name]
	if !ok {
		return ErrNotFound
	}
	if r.role == "admin" && m.adminCountLocked() <= 1 {
		return ErrLastAdmin
	}
	delete(m.users, name)
	return nil
}

// adminCountLocked counts admin users. Callers must hold the lock.
func (m *Manager) adminCountLocked() int {
	n := 0
	for _, r := range m.users {
		if r.role == "admin" {
			n++
		}
	}
	return n
}

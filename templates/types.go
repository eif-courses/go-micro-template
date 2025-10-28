package templates

import (
	"errors"
	"strings"
)

// User struct - shared between main.go and templates
type User struct {
	ID       string
	Email    string
	Password string // In production, use hashed passwords!
	Role     string
	Name     string
}

// LoginRequest - for form data
type LoginRequest struct {
	Email    string
	Password string
}

// SignupRequest - for form data
type SignupRequest struct {
	Email           string
	Password        string
	ConfirmPassword string
}

// ============= VALIDATION METHODS =============

// ValidateUser - validate user data
func (u *User) ValidateUser() error {
	if strings.TrimSpace(u.Email) == "" {
		return errors.New("email cannot be empty")
	}
	if strings.TrimSpace(u.Name) == "" {
		return errors.New("name cannot be empty")
	}
	if strings.TrimSpace(u.Password) == "" {
		return errors.New("password cannot be empty")
	}
	if len(u.Password) < 6 {
		return errors.New("password must be at least 6 characters")
	}
	if !IsValidRole(u.Role) {
		return errors.New("invalid role: " + u.Role)
	}
	return nil
}

// IsAdmin - check if user has admin role
func (u *User) IsAdmin() bool {
	return u.Role == RoleAdmin
}

// ValidateLoginRequest - validate login form
func (l *LoginRequest) Validate() error {
	if strings.TrimSpace(l.Email) == "" {
		return errors.New("email is required")
	}
	if strings.TrimSpace(l.Password) == "" {
		return errors.New("password is required")
	}
	return nil
}

// ValidateSignupRequest - validate signup form
func (s *SignupRequest) Validate() error {
	if strings.TrimSpace(s.Email) == "" {
		return errors.New("email is required")
	}
	if strings.TrimSpace(s.Password) == "" {
		return errors.New("password is required")
	}
	if len(s.Password) < 6 {
		return errors.New("password must be at least 6 characters")
	}
	if s.Password != s.ConfirmPassword {
		return errors.New("passwords do not match")
	}
	return nil
}

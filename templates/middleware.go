package templates

import (
	"net/http"
)

// Role constants for consistent role management
const (
	RoleAdmin     = "admin"
	RoleModerator = "moderator"
	RoleUser      = "user"
)

// ValidRoles - list of all valid roles in the system
var ValidRoles = []string{RoleAdmin, RoleModerator, RoleUser}

// IsValidRole - check if a role is valid
func IsValidRole(role string) bool {
	for _, validRole := range ValidRoles {
		if role == validRole {
			return true
		}
	}
	return false
}

// IsAdmin - helper function to check if user is admin
func IsAdmin(role string) bool {
	return role == RoleAdmin
}

// IsModerator - helper function to check if user is moderator
func IsModerator(role string) bool {
	return role == RoleModerator
}

// IsModeratorOrAdmin - helper function to check if user is moderator or admin
func IsModeratorOrAdmin(role string) bool {
	return role == RoleModerator || role == RoleAdmin
}

// AuthMiddleware - Middleware to check if user is authenticated
// If not authenticated, redirects to login page
// If authenticated, stores user data in request context for later use
func AuthMiddleware(sessionManager interface {
	GetBool(r interface{}, key string) bool
}) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// Check if user is authenticated
			authenticated := sessionManager.GetBool(r.Context(), "authenticated")

			if !authenticated {
				// Redirect to login if not authenticated
				http.Redirect(w, r, "/login", http.StatusSeeOther)
				return
			}

			// User is authenticated, proceed to next handler
			next.ServeHTTP(w, r)
		})
	}
}

// AdminMiddleware - Middleware to check if user is admin
// Must be used AFTER AuthMiddleware
func AdminMiddleware(sessionManager interface {
	GetString(r interface{}, key string) string
}) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// Get user role from session
			role := sessionManager.GetString(r.Context(), "role")

			// Check if user is admin
			if !IsAdmin(role) {
				// Return 403 Forbidden
				http.Error(w, "Access Denied - Admin privileges required", http.StatusForbidden)
				return
			}

			// User is admin, proceed to next handler
			next.ServeHTTP(w, r)
		})
	}
}

// RoleMiddleware - Generic middleware to check specific roles
// Pass the required role as parameter
func RoleMiddleware(requiredRole string, sessionManager interface {
	GetString(r interface{}, key string) string
}) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			role := sessionManager.GetString(r.Context(), "role")

			if role != requiredRole {
				http.Error(w, "Access Denied", http.StatusForbidden)
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}

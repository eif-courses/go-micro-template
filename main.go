package main

import (
	"fmt"
	"log"
	"net/http"
	"time"

	"go-micro-template/templates"

	"github.com/alexedwards/scs/v2"
	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
)

var sessionManager *scs.SessionManager

// Dummy database (in-memory)
var users = map[string]templates.User{
	"1": {
		ID:       "1",
		Email:    "admin@example.com",
		Password: "admin123",
		Role:     templates.RoleAdmin,
		Name:     "Admin User",
	},
	"2": {
		ID:       "2",
		Email:    "moderator@example.com",
		Password: "mod123",
		Role:     templates.RoleModerator, // Use constant from templates package
		Name:     "Moderator User",
	},
	"3": {
		ID:       "3",
		Email:    "user@example.com",
		Password: "user123",
		Role:     templates.RoleUser,
		Name:     "Regular User",
	},
	"4": {
		ID:       "4",
		Email:    "test@example.com",
		Password: "password",
		Role:     templates.RoleUser,
		Name:     "Test User",
	},
}

var emailIndex = map[string]string{
	"admin@example.com":     "1",
	"moderator@example.com": "2",
	"user@example.com":      "3",
	"test@example.com":      "4",
}

func init() {
	sessionManager = scs.New()
	sessionManager.Lifetime = 24 * time.Hour
	sessionManager.Cookie.Persist = true
	sessionManager.Cookie.Secure = false
	sessionManager.Cookie.HttpOnly = true
	sessionManager.Cookie.SameSite = http.SameSiteLaxMode
}

func main() {
	r := chi.NewRouter()

	// Global middleware
	r.Use(middleware.Logger)
	r.Use(middleware.Recoverer)
	r.Use(sessionManager.LoadAndSave)

	// Public routes (NO auth required)
	r.Get("/", handleHome)
	r.Get("/login", handleLoginPage)
	r.Post("/login", handleLogin)
	r.Get("/signup", handleSignupPage)
	r.Post("/signup", handleSignup)
	r.Handle("/static/*", http.StripPrefix("/static", http.FileServer(http.Dir("static"))))

	// Protected routes group (auth required)
	r.Group(func(r chi.Router) {
		r.Use(ProtectedMiddleware())

		r.Get("/dashboard", handleDashboard)
		r.Get("/profile", handleProfile)
		r.Get("/logout", handleLogout)
	})

	// User routes (auth + user role required)
	r.Group(func(r chi.Router) {
		r.Use(ProtectedMiddleware())
		r.Use(RequireRole(templates.RoleUser, templates.RoleModerator, templates.RoleAdmin))

		r.Get("/user/settings", handleUserSettings)
		r.Post("/user/update", handleUserUpdate)
	})

	// Moderator routes (auth + moderator role required)
	r.Group(func(r chi.Router) {
		r.Use(ProtectedMiddleware())
		r.Use(RequireRole(templates.RoleModerator, templates.RoleAdmin))

		r.Get("/moderate/content", handleModerateContent)
		r.Post("/moderate/approve", handleApproveContent)
		r.Post("/moderate/reject", handleRejectContent)
	})

	// Admin routes (auth + admin role required)
	r.Group(func(r chi.Router) {
		r.Use(ProtectedMiddleware())
		r.Use(AdminOnlyMiddleware())

		r.Get("/users", handleUsers)
		r.Get("/admin/settings", handleAdminSettings)
		r.Post("/admin/user/delete", handleDeleteUser)
		r.Post("/admin/user/role", handleChangeUserRole)
	})

	log.Println("Starting server on :3000")
	if err := http.ListenAndServe(":3000", r); err != nil {
		log.Fatalf("Server error: %v", err)
	}
}

// ==================== MIDDLEWARE ====================

// ProtectedMiddleware - Requires authentication
func ProtectedMiddleware() func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			authenticated := sessionManager.GetBool(r.Context(), "authenticated")

			if !authenticated {
				http.Redirect(w, r, "/login", http.StatusSeeOther)
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}

// RequireRole - Requires specific role(s). Accept multiple roles (hierarchical)
// Example: RequireRole("admin") - only admin
// Example: RequireRole("moderator", "admin") - moderator or admin
func RequireRole(allowedRoles ...string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			userRole := sessionManager.GetString(r.Context(), "role")

			// Validate role exists in system
			if !templates.IsValidRole(userRole) {
				http.Error(w, "Invalid user role", http.StatusInternalServerError)
				return
			}

			// Check if user's role is in allowed roles
			hasAccess := false
			for _, role := range allowedRoles {
				if userRole == role {
					hasAccess = true
					break
				}
			}

			if !hasAccess {
				http.Error(w, "Access Denied - Insufficient privileges", http.StatusForbidden)
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}

// AdminOnlyMiddleware - Shorthand for admin-only routes
func AdminOnlyMiddleware() func(http.Handler) http.Handler {
	return RequireRole(templates.RoleAdmin)
}

// ModeratorOrAdminMiddleware - Shorthand for moderator+ routes
func ModeratorOrAdminMiddleware() func(http.Handler) http.Handler {
	return RequireRole(templates.RoleModerator, templates.RoleAdmin)
}

// ==================== PUBLIC HANDLERS ====================

func handleHome(w http.ResponseWriter, r *http.Request) {
	component := templates.HomePage()
	if err := component.Render(r.Context(), w); err != nil {
		log.Printf("Error rendering home: %v", err)
		http.Error(w, "Error rendering page", http.StatusInternalServerError)
	}
}

func handleLoginPage(w http.ResponseWriter, r *http.Request) {
	component := templates.LoginPage()
	if err := component.Render(r.Context(), w); err != nil {
		log.Printf("Error rendering login page: %v", err)
		http.Error(w, "Error rendering page", http.StatusInternalServerError)
	}
}

func handleLogin(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Bad request", http.StatusBadRequest)
		return
	}

	loginReq := templates.LoginRequest{
		Email:    r.FormValue("email"),
		Password: r.FormValue("password"),
	}

	// Validate login request
	if err := loginReq.Validate(); err != nil {
		component := templates.LoginPageWithError(err.Error())
		component.Render(r.Context(), w)
		return
	}

	// Check if user exists
	userID, exists := emailIndex[loginReq.Email]
	if !exists {
		component := templates.LoginPageWithError("Invalid email or password")
		component.Render(r.Context(), w)
		return
	}

	user := users[userID]

	// Verify password (in production, use bcrypt)
	if user.Password != loginReq.Password {
		component := templates.LoginPageWithError("Invalid email or password")
		component.Render(r.Context(), w)
		return
	}

	// Validate user role before setting session
	if !templates.IsValidRole(user.Role) {
		log.Printf("User %s has invalid role: %s", user.Email, user.Role)
		http.Error(w, "User account error", http.StatusInternalServerError)
		return
	}

	// Set session data
	sessionManager.Put(r.Context(), "userID", user.ID)
	sessionManager.Put(r.Context(), "email", user.Email)
	sessionManager.Put(r.Context(), "role", user.Role)
	sessionManager.Put(r.Context(), "name", user.Name)
	sessionManager.Put(r.Context(), "authenticated", true)

	log.Printf("User logged in: %s (role: %s)", user.Email, user.Role)

	http.Redirect(w, r, "/dashboard", http.StatusSeeOther)
}

func handleSignupPage(w http.ResponseWriter, r *http.Request) {
	component := templates.SignupPage()
	if err := component.Render(r.Context(), w); err != nil {
		log.Printf("Error rendering signup page: %v", err)
		http.Error(w, "Error rendering page", http.StatusInternalServerError)
	}
}

func handleSignup(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Bad request", http.StatusBadRequest)
		return
	}

	signupReq := templates.SignupRequest{
		Email:           r.FormValue("email"),
		Password:        r.FormValue("password"),
		ConfirmPassword: r.FormValue("confirm_password"),
	}

	// Validate signup request
	if err := signupReq.Validate(); err != nil {
		component := templates.SignupPageWithError(err.Error())
		component.Render(r.Context(), w)
		return
	}

	// Check if email already exists
	if _, exists := emailIndex[signupReq.Email]; exists {
		component := templates.SignupPageWithError("Email already registered")
		component.Render(r.Context(), w)
		return
	}

	// Create new user with default role
	newID := fmt.Sprintf("%d", len(users)+1)
	newUser := templates.User{
		ID:       newID,
		Email:    signupReq.Email,
		Password: signupReq.Password, // In production, hash this!
		Role:     templates.RoleUser, // Default role for new users
		Name:     signupReq.Email,
	}

	// Validate user data before saving
	if err := newUser.ValidateUser(); err != nil {
		log.Printf("Invalid user data: %v", err)
		component := templates.SignupPageWithError("Invalid user data")
		component.Render(r.Context(), w)
		return
	}

	// Save new user
	users[newID] = newUser
	emailIndex[signupReq.Email] = newID

	log.Printf("New user registered: %s (id: %s)", newUser.Email, newUser.ID)

	// Auto-login after signup
	sessionManager.Put(r.Context(), "userID", newUser.ID)
	sessionManager.Put(r.Context(), "email", newUser.Email)
	sessionManager.Put(r.Context(), "role", newUser.Role)
	sessionManager.Put(r.Context(), "name", newUser.Name)
	sessionManager.Put(r.Context(), "authenticated", true)

	http.Redirect(w, r, "/dashboard", http.StatusSeeOther)
}

// ==================== PROTECTED HANDLERS ====================

func handleLogout(w http.ResponseWriter, r *http.Request) {
	email := sessionManager.GetString(r.Context(), "email")

	if err := sessionManager.Destroy(r.Context()); err != nil {
		log.Printf("Error destroying session for %s: %v", email, err)
		http.Error(w, "Error logging out", http.StatusInternalServerError)
		return
	}

	log.Printf("User logged out: %s", email)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func handleDashboard(w http.ResponseWriter, r *http.Request) {
	email := sessionManager.GetString(r.Context(), "email")
	userID := sessionManager.GetString(r.Context(), "userID")
	role := sessionManager.GetString(r.Context(), "role")
	name := sessionManager.GetString(r.Context(), "name")

	// Validate role
	if !templates.IsValidRole(role) {
		http.Error(w, "Invalid user role", http.StatusInternalServerError)
		return
	}

	component := templates.DashboardPage(email, userID, role, name)
	if err := component.Render(r.Context(), w); err != nil {
		log.Printf("Error rendering dashboard: %v", err)
		http.Error(w, "Error rendering page", http.StatusInternalServerError)
	}
}

func handleProfile(w http.ResponseWriter, r *http.Request) {
	email := sessionManager.GetString(r.Context(), "email")
	name := sessionManager.GetString(r.Context(), "name")
	role := sessionManager.GetString(r.Context(), "role")

	component := templates.ProfilePage(email, name, role)
	if err := component.Render(r.Context(), w); err != nil {
		log.Printf("Error rendering profile: %v", err)
		http.Error(w, "Error rendering page", http.StatusInternalServerError)
	}
}

// ==================== USER HANDLERS ====================

func handleUserSettings(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html")
	w.Write([]byte(`
		<!DOCTYPE html>
		<html>
		<head>
			<title>User Settings</title>
			<style>
				body { font-family: Arial, sans-serif; margin: 2rem; }
				.container { max-width: 600px; margin: 0 auto; }
				a { color: #667eea; text-decoration: none; }
				a:hover { text-decoration: underline; }
			</style>
		</head>
		<body>
			<div class="container">
				<h1>User Settings</h1>
				<p>Manage your account settings here.</p>
				<p><strong>Accessible to:</strong> user, moderator, admin</p>
				<a href="/dashboard">← Back to Dashboard</a>
			</div>
		</body>
		</html>
	`))
}

func handleUserUpdate(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Write([]byte(`{"status": "success", "message": "Settings updated"}`))
}

// ==================== MODERATOR HANDLERS ====================

func handleModerateContent(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html")
	w.Write([]byte(`
		<!DOCTYPE html>
		<html>
		<head>
			<title>Moderate Content</title>
			<style>
				body { font-family: Arial, sans-serif; margin: 2rem; }
				.container { max-width: 600px; margin: 0 auto; }
				a { color: #667eea; text-decoration: none; }
				a:hover { text-decoration: underline; }
			</style>
		</head>
		<body>
			<div class="container">
				<h1>Content Moderation</h1>
				<p>Review and moderate user content.</p>
				<p><strong>Accessible to:</strong> moderator, admin</p>
				<a href="/dashboard">← Back to Dashboard</a>
			</div>
		</body>
		</html>
	`))
}

func handleApproveContent(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Write([]byte(`{"status": "success", "message": "Content approved"}`))
}

func handleRejectContent(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Write([]byte(`{"status": "success", "message": "Content rejected"}`))
}

// ==================== ADMIN HANDLERS ====================

func handleUsers(w http.ResponseWriter, r *http.Request) {
	var userList []templates.User
	for _, user := range users {
		userList = append(userList, user)
	}

	component := templates.UsersPage(userList)
	if err := component.Render(r.Context(), w); err != nil {
		log.Printf("Error rendering users page: %v", err)
		http.Error(w, "Error rendering page", http.StatusInternalServerError)
	}
}

func handleAdminSettings(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html")
	w.Write([]byte(`
		<!DOCTYPE html>
		<html>
		<head>
			<title>Admin Settings</title>
			<style>
				body { font-family: Arial, sans-serif; margin: 2rem; }
				.container { max-width: 600px; margin: 0 auto; }
				a { color: #667eea; text-decoration: none; }
				a:hover { text-decoration: underline; }
			</style>
		</head>
		<body>
			<div class="container">
				<h1>Admin Settings</h1>
				<p>System administration panel.</p>
				<p><strong>Accessible to:</strong> admin only</p>
				<a href="/dashboard">← Back to Dashboard</a>
			</div>
		</body>
		</html>
	`))
}

func handleDeleteUser(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Write([]byte(`{"status": "success", "message": "User deleted"}`))
}

func handleChangeUserRole(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Write([]byte(`{"status": "success", "message": "User role changed"}`))
}

// ==================== HELPER FUNCTIONS ====================

// IsAuthenticated - Check if user is authenticated
func IsAuthenticated(r *http.Request) bool {
	return sessionManager.GetBool(r.Context(), "authenticated")
}

// GetUserEmail - Get email from session
func GetUserEmail(r *http.Request) string {
	return sessionManager.GetString(r.Context(), "email")
}

// GetUserRole - Get role from session
func GetUserRole(r *http.Request) string {
	return sessionManager.GetString(r.Context(), "role")
}

// HasRole - Check if user has specific role
func HasRole(r *http.Request, role string) bool {
	userRole := sessionManager.GetString(r.Context(), "role")
	return userRole == role
}

// HasAnyRole - Check if user has any of the specified roles
func HasAnyRole(r *http.Request, roles ...string) bool {
	userRole := sessionManager.GetString(r.Context(), "role")
	for _, role := range roles {
		if userRole == role {
			return true
		}
	}
	return false
}

// IsAdmin - Check if user is admin
func IsAdmin(r *http.Request) bool {
	userRole := sessionManager.GetString(r.Context(), "role")
	return templates.IsAdmin(userRole)
}

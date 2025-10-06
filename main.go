package main


import (
	"fmt"
	"net/http"
	 "sync/atomic"
	 "encoding/json"
	 "log"
	 "strings"
	 _ "github.com/lib/pq"
	 "github.com/joho/godotenv"
	 "github.com/google/uuid"
	 "os"
	 "database/sql"
	 "github.com/hachimB/chirpy/internal/database"
	 "github.com/hachimB/chirpy/internal/auth"
	 "context"
	 "time"
	 "sort"
)


type apiConfig struct {
	fileserverHits atomic.Int32
	dataBs *database.Queries
	platform string
	jwtSecret string
	polkaKey string
}


func (cfg *apiConfig) middlewareMetricsInc(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cfg.fileserverHits.Add(1)
		next.ServeHTTP(w, r)
	})
}


func (cfg * apiConfig) numberOfReq() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request){
		html := fmt.Sprintf("<html><body><h1>Welcome, Chirpy Admin</h1><p>Chirpy has been visited %d times!</p></body></html>", cfg.fileserverHits.Load())
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write([]byte(html))
	})
}


func (cfg * apiConfig) reset() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cfg.platform = os.Getenv("PLATFORM")
		if cfg.platform != "dev" {
			respondWithError(w, 403, "403 Forbidden")
			return
		}

		err := cfg.dataBs.DeleteUsers(context.Background())
		if err != nil {
			respondWithError(w, http.StatusInternalServerError, "something went wrong!")
		}
	})
}


func respondWithError(w http.ResponseWriter, code int, msg string) {
	w.WriteHeader(code)
	resp := map[string]string{"error": msg}
	json.NewEncoder(w).Encode(resp)
}


func respondWithJSON(w http.ResponseWriter, code int, payload interface{}) {
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(payload)
}


func cleannedBody(bodyString string) string {
	elems := strings.Split(bodyString, " ")
	slc := make([]string, 0)
	for i := range elems {
		if strings.ToLower(elems[i]) == "kerfuffle" ||  strings.ToLower(elems[i]) == "sharbert" || strings.ToLower(elems[i]) == "fornax" {
			slc = append(slc, "****")
		} else {
			slc = append(slc, elems[i])
		}
	}
	cleanedString := strings.Join(slc, " ")
	return cleanedString
}




func main() {
	
	godotenv.Load()

	apiCfg := &apiConfig{}

	dbUrl := os.Getenv("DB_URL")
	secret := os.Getenv("JWT_SECRET")
	apiCfg.polkaKey = os.Getenv("POLKA_KEY")


	db, err := sql.Open("postgres", dbUrl)
	dbQueries := database.New(db)
	apiCfg.dataBs = dbQueries



	serveMux := http.NewServeMux()
	server := &http.Server{Addr: ":8080", Handler: serveMux}

	serveMux.Handle("/app/",  http.StripPrefix("/app/", apiCfg.middlewareMetricsInc(http.FileServer(http.Dir(".")))))
	serveMux.Handle("/assets/", http.StripPrefix("/assets/", http.FileServer(http.Dir("./assets"))))
	serveMux.Handle("GET /admin/metrics", apiCfg.numberOfReq())
	serveMux.Handle("POST /admin/reset", apiCfg.reset())


	serveMux.HandleFunc("GET /api/healthz", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request){
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("OK"))
	}))

	serveMux.HandleFunc("POST /api/chirps", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request){
		
		w.Header().Set("Content-Type", "application/json")

		type jsonBody struct {
			Body string `json:"body"`
		}

		type resp struct {
			Id string `json:"id"`
			CreatedAt string `json:"created_at"`
			UpdatedAt string `json:"updated_at"`
			Body string `json:"body"`
			UserID string `json:"user_id"`
		}

		jBody := jsonBody{}
		decoder := json.NewDecoder(r.Body)
		err := decoder.Decode(&jBody)
		if err != nil {
			respondWithError(w, http.StatusBadRequest, "Invalid Json Body")
			return
		}

		if len(jBody.Body) > 140 {
			respondWithError(w, http.StatusBadRequest, "Chirp is too long")
			return
		}

		cleanedString := cleannedBody(jBody.Body)


		tokenString, err := auth.GetBearerToken(r.Header)
		if err != nil {
    		respondWithError(w, http.StatusUnauthorized, "Missing or invalid token")
    		return
		}

		userID, err := auth.ValidateJWT(tokenString, secret)
		if err != nil {
			respondWithError(w, http.StatusUnauthorized, "Invalid token")
    		return
		}


		chirp, err := apiCfg.dataBs.CreateChirp(context.Background(), database.CreateChirpParams{Body: cleanedString, UserID: userID})
		if err != nil {
			respondWithError(w, http.StatusInternalServerError, "Could not create chirp")
			return
		}


		rps := resp{
			Id: chirp.ID.String(),
			CreatedAt: chirp.CreatedAt.Format(time.RFC3339),
			UpdatedAt: chirp.UpdatedAt.Format(time.RFC3339),
			Body: chirp.Body,
			UserID: chirp.UserID.String(),
		}

		respondWithJSON(w, http.StatusCreated, rps)
	}))


	serveMux.HandleFunc("POST /api/users", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request){
		w.Header().Set("Content-Type", "application/json")

		type requestBody struct {
			Password string `json:"password"`
			Email string `json:"email"`
		}

		type userResponse struct {
			Id 		  string `json:"id"`
			CreatedAt string `json:"created_at"`
    		UpdatedAt string `json:"updated_at"`
    		Email     string `json:"email"`
			IsChirpyRed bool `json:"is_chirpy_red"`
		}

		reqBody := &requestBody{}
		err := json.NewDecoder(r.Body).Decode(reqBody)
		if err != nil {
			respondWithError(w, http.StatusBadRequest, "Something went wrong!")
			return
		}

		passw, err := auth.HashPassword(reqBody.Password)
		if err != nil {
			respondWithError(w, http.StatusInternalServerError, "Password error !")
			return
		}
		user, err := apiCfg.dataBs.CreateUser(context.Background(), database.CreateUserParams{Email: reqBody.Email, HashedPassword: passw})
		if err != nil {
			respondWithError(w, http.StatusInternalServerError, "Something went wrong!!")
			return
		}


		response := userResponse{
			Id: user.ID.String(),
			CreatedAt: user.CreatedAt.Format(time.RFC3339),
			UpdatedAt: user.UpdatedAt.Format(time.RFC3339),
			Email: user.Email,
			IsChirpyRed: user.IsChirpyRed,
		}

		respondWithJSON(w, 201, response)
	}))
	

	serveMux.HandleFunc("GET /api/chirps", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request){
		w.Header().Set("Content-Type", "application/json")

		type chirpResponse struct {
    		ID        string    `json:"id"`
    		CreatedAt time.Time `json:"created_at"`
    		UpdatedAt time.Time `json:"updated_at"`
    		Body      string    `json:"body"`
    		UserID    string    `json:"user_id"`
		}

		s := r.URL.Query().Get("author_id")
		sortQuery := r.URL.Query().Get("sort")

		if s != "" {
			authorId, err := uuid.Parse(s)
			if err != nil {
				respondWithError(w, http.StatusInternalServerError, "Can not parse the author's ID")
				return
			}
			
			chirpsByUserID, err := apiCfg.dataBs.GetChirpByUserID(context.Background(), authorId)
			if err != nil {
				respondWithError(w, http.StatusInternalServerError, "Something went wrong !")
				return
			}
			resp := make([]chirpResponse, len(chirpsByUserID))

			for i := range chirpsByUserID {
				resp[i].ID = chirpsByUserID[i].ID.String()
				resp[i].CreatedAt = chirpsByUserID[i].CreatedAt
				resp[i].UpdatedAt = chirpsByUserID[i].UpdatedAt
				resp[i].Body = chirpsByUserID[i].Body
				resp[i].UserID = chirpsByUserID[i].UserID.String()
			}

			if sortQuery == "desc" {
				sort.Slice(resp, func(i, j int) bool{return resp[i].CreatedAt.After(resp[j].CreatedAt)})
				respondWithJSON(w, http.StatusOK, resp)
				return
			}
			respondWithJSON(w, http.StatusOK, resp)

		} else {

			chirps, err := apiCfg.dataBs.GetChirps(context.Background())
		if err != nil {
			respondWithError(w, http.StatusInternalServerError, "Something went wrong !!")
			return
		}
		
		chirpResp := make([]chirpResponse, len(chirps))

		for i := range chirps {
			chirpResp[i].ID = chirps[i].ID.String()
			chirpResp[i].CreatedAt = chirps[i].CreatedAt
			chirpResp[i].UpdatedAt = chirps[i].UpdatedAt
			chirpResp[i].Body = chirps[i].Body
			chirpResp[i].UserID = chirps[i].UserID.String()
		}

		if sortQuery == "desc" {
			sort.Slice(chirpResp, func(i, j int) bool{return chirpResp[i].CreatedAt.After(chirpResp[j].CreatedAt)})
			respondWithJSON(w, http.StatusOK, chirpResp)
			return
		}
		respondWithJSON(w, http.StatusOK, chirpResp)
		}

	}))


	serveMux.HandleFunc("GET /api/chirps/{chirpID}", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request){
		w.Header().Set("Content-Type", "application/json")

		type chirpResponse struct {
    		ID        string    `json:"id"`
    		CreatedAt time.Time `json:"created_at"`
    		UpdatedAt time.Time `json:"updated_at"`
    		Body      string    `json:"body"`
    		UserID    string    `json:"user_id"`
		}

		chirpID := r.PathValue("chirpID")
		uid, err := uuid.Parse(chirpID)
		if err != nil {
			respondWithError(w, http.StatusBadRequest, "Can not parse The ID !")
			return
		}

		chirp, err := apiCfg.dataBs.GetOneChirp(context.Background(), uid)
		if err != nil {
			respondWithError(w, http.StatusNotFound, "Not Found")
			return
		}

		response := chirpResponse{
			ID: chirp.ID.String(),
			CreatedAt: chirp.CreatedAt,
			UpdatedAt: chirp.UpdatedAt,
			Body: chirp.Body,
			UserID: chirp.UserID.String(),
		}

		respondWithJSON(w, http.StatusOK, response)
	}))

	serveMux.HandleFunc("POST /api/login", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request){
		w.Header().Set("Content-Type", "application/json")

		type request struct {
			Password string `json:"password"`
			Email string `json:"email"`
		}

		type response struct {
			Id string `json:"id"`
			CreatedAt time.Time `json:"created_at"`
			UpdatedAt time.Time `json:"updated_at"`
			IsChirpyRed bool `json:"is_chirpy_red"`
			Email string `json:"email"`
			Token string `json:"token"`
			RefreshToken string `json:"refresh_token"`
		}

		req := &request{}
		err := json.NewDecoder(r.Body).Decode(req)
		if err != nil {
			respondWithError(w, http.StatusBadRequest, "Invalid JSON !")
			return
		}


		user, err := apiCfg.dataBs.GetUserByEmail(context.Background(), req.Email)
		if err != nil || auth.CheckPasswordHash(req.Password, user.HashedPassword) != nil{
			respondWithError(w, http.StatusUnauthorized, "Incorrect email or password")
			return
		}


		accessToken, err := auth.MakeJWT(user.ID, secret, 1 * time.Hour)
		if err != nil {
			respondWithError(w, http.StatusInternalServerError, "Token error!")
			return
		}

		refreshToken, err := auth.MakeRefreshToken()
		if err != nil {
			respondWithError(w, http.StatusInternalServerError, "Refresh token Error!")
			return
		}

		refreshTok, err := apiCfg.dataBs.CreateRefreshToken(context.Background(), database.CreateRefreshTokenParams{Token: refreshToken, UserID: user.ID, ExpiresAt: time.Now().Add(60 * 24 * time.Hour)})
		if err != nil {
			respondWithError(w, http.StatusInternalServerError, "Can not create a Refresh token!")
			return
		}

		res := response{
			Id: user.ID.String(),
			CreatedAt: user.CreatedAt,
			UpdatedAt: user.UpdatedAt,
			IsChirpyRed: user.IsChirpyRed,
			Email: user.Email,
			Token: accessToken,
			RefreshToken: refreshTok.Token,
		}

		respondWithJSON(w, http.StatusOK, res)
	}))

	serveMux.HandleFunc("POST /api/refresh", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request){
		w.Header().Set("Content-Type", "application/json")

		type response struct {
			Token string `json:"token"`
		}

		refreshTok, err := auth.GetBearerToken(r.Header)
		if err != nil {
    		respondWithError(w, http.StatusUnauthorized, "Missing or invalid token")
    		return
		}

		userFromRefreshToken, err := apiCfg.dataBs.GetUserFromRefreshToken(context.Background(), refreshTok)
		if err != nil || userFromRefreshToken.ExpiresAt.Before(time.Now()) || userFromRefreshToken.RevokedAt.Valid{
    		respondWithError(w, http.StatusUnauthorized, "Invalid or expired refresh token")
    		return
		}

		newAccessToken, err := auth.MakeJWT(userFromRefreshToken.ID, secret, time.Hour)
		if err != nil {
        	respondWithError(w, http.StatusInternalServerError, "Could not create access token")
        	return
    	}

		respondWithJSON(w, http.StatusOK, response{Token: newAccessToken})
	}))


	serveMux.HandleFunc("POST /api/revoke", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request){
		w.Header().Set("Content-Type", "application/json")

		refreshTok, err := auth.GetBearerToken(r.Header)
		if err != nil {
			respondWithError(w, http.StatusUnauthorized, "Missing or invalid token")
    		return
		}

		_, err = apiCfg.dataBs.RevokeToken(context.Background(), refreshTok)
		if err != nil {
			respondWithError(w, http.StatusInternalServerError, "Could not revoke the token")
			return
		}
		w.WriteHeader(204)
	}))


	serveMux.HandleFunc("PUT /api/users", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request){
		w.Header().Set("Content-Type", "application/json")

		type request struct {
			Email string `json:"email"`
			Password string `json:"password"`
		}

		type response struct {
			Id 		  string `json:"id"`
			CreatedAt time.Time `json:"created_at"`
    		UpdatedAt time.Time `json:"updated_at"`
    		Email     string `json:"email"`
			IsChirpyRed bool `json:"is_chirpy_red"`
		}

		req := &request{}
		err := json.NewDecoder(r.Body).Decode(req)
		if err != nil {
			respondWithError(w, http.StatusBadRequest, "Something went wrong!")
			return
		}

		accessToken, err := auth.GetBearerToken(r.Header)
		if err != nil {
			respondWithError(w, http.StatusUnauthorized, "Missing correct token")
			return
		}

		id, err := auth.ValidateJWT(accessToken, secret)
		if err != nil {
			respondWithError(w, http.StatusUnauthorized, "Bad token")
			return
		}

		hashedPassword, err := auth.HashPassword(req.Password)
		if err != nil {
			respondWithError(w, http.StatusUnauthorized, "Incorrect password")
			return
		}

		updatedUser, err := apiCfg.dataBs.UpdateUser(context.Background(), database.UpdateUserParams{Email: req.Email, HashedPassword: hashedPassword, ID:id})
		if err != nil {
			respondWithError(w, http.StatusUnauthorized,"Something went wrong !!")
			return
		}
		

		res := response{
			Id: updatedUser.ID.String(),
			CreatedAt: updatedUser.CreatedAt,
			UpdatedAt: updatedUser.UpdatedAt,
			Email: updatedUser.Email,
			IsChirpyRed: updatedUser.IsChirpyRed,
		}

		respondWithJSON(w, http.StatusOK, res)

	}))


	serveMux.HandleFunc("DELETE /api/chirps/{chirpID}", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request){
		w.Header().Set("Type-Content", "application/json")

		accessToken, err := auth.GetBearerToken(r.Header)
		if err != nil {
			respondWithError(w, 401, "Missing correct token")
			return
		}

		chirpID := r.PathValue("chirpID")
		chpId, err := uuid.Parse(chirpID)
		if err != nil {
			respondWithError(w, http.StatusBadRequest, "Can not parse The ID !")
			return
		}

		uid, err := auth.ValidateJWT(accessToken, secret)
		if err != nil {
			respondWithError(w, 401, "Bad token")
			return
		}


		rowsDeleted, err := apiCfg.dataBs.DeleteChirp(context.Background(), database.DeleteChirpParams{ID: chpId, UserID: uid})
		if err != nil {
			respondWithError(w, http.StatusNotFound,"User not found")
			return
		}

		if rowsDeleted == 0 {
    		respondWithError(w, http.StatusForbidden, "You are not the author of this chirp")
    		return
		}

		w.WriteHeader(204)
	}))


	serveMux.HandleFunc("POST /api/polka/webhooks", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request){
		w.Header().Set("Type-Content", "application/json")

		type request struct {
	        Event string `json:"event"`
	        Data  struct {
		    UserID string `json:"user_id"`
	        } `json:"data"`
        }
        
		apiKey, err := auth.GetAPIKey(r.Header)
		if err != nil {
			respondWithError(w, 401, "Key not found")
			return
		}

		if apiKey != apiCfg.polkaKey {
			respondWithError(w, 401, "Bad Key !!!")
			return
		}


		req := &request{}

		err = json.NewDecoder(r.Body).Decode(req)
		if err != nil {
			respondWithError(w, http.StatusBadRequest, "Something went wrong!")
            return 
		}

		if req.Event != "user.upgraded" {
			w.WriteHeader(204)
			return
		}
         
		parsed, err := uuid.Parse(req.Data.UserID)
		if err != nil {
			respondWithError(w, http.StatusInternalServerError, "Can not parse ID")
            return
		}

		_, err = apiCfg.dataBs.UpdateUserToChirpyRed(context.Background(), parsed)
		if err != nil {
			respondWithError(w, http.StatusNotFound, "User not found")
			return
		}

		w.WriteHeader(204)

	}))
	



	// Turning up the server
	err = server.ListenAndServe()
	if err != nil {
		log.Printf("An Error occured: %w\n", err)
	}
}

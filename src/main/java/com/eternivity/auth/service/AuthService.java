package com.eternivity.auth.service;

import com.eternivity.auth.dto.AuthResponse;
import com.eternivity.auth.dto.LoginRequest;
import com.eternivity.auth.dto.RegisterRequest;
import com.eternivity.auth.dto.UserInfoResponse;
import com.eternivity.auth.entity.RefreshToken;
import com.eternivity.auth.entity.User;
import com.eternivity.auth.entity.UserSubscription;
import com.eternivity.auth.exception.InvalidCredentialsException;
import com.eternivity.auth.exception.TooManyAttemptsException;
import com.eternivity.auth.ratelimit.RateLimiter;
import com.eternivity.auth.security.PasswordRules;
import com.eternivity.auth.exception.UserAlreadyExistsException;
import com.eternivity.auth.exception.UserNotFoundException;
import com.eternivity.auth.repository.RefreshTokenRepository;
import com.eternivity.auth.repository.UserRepository;
import com.eternivity.auth.repository.UserSubscriptionRepository;
import com.eternivity.auth.repository.OAuthAccountRepository;
import com.eternivity.auth.security.JwtTokenProvider;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

@Service
public class AuthService {

    private final UserRepository userRepository;
    private final UserSubscriptionRepository userSubscriptionRepository;
    private final RefreshTokenRepository refreshTokenRepository;
    private final OAuthAccountRepository oAuthAccountRepository;
    private final PasswordEncoder passwordEncoder;

    static final String INVALID_LOGIN =
            "Invalid username, email or password. If you signed up with Google, use Google sign-in.";

    /** 10 failed passwords per account in 15 minutes, then a pause until the window passes. */
    private final RateLimiter failedLogins = new RateLimiter(10, 15 * 60_000L);

    private volatile String timingEqualiserHash;

    /** A real bcrypt hash of a random value, so unknown accounts cost the same time as real ones. */
    private String timingEqualiserHash() {
        String h = timingEqualiserHash;
        if (h == null) {
            h = passwordEncoder.encode(UUID.randomUUID().toString());
            timingEqualiserHash = h;
        }
        return h;
    }
    private final JwtTokenProvider tokenProvider;
    private final UserSubscriptionService userSubscriptionService;

    private final AccountDeletionStore deletions;

    public AuthService(UserRepository userRepository,
                       UserSubscriptionRepository userSubscriptionRepository,
                       RefreshTokenRepository refreshTokenRepository,
                       OAuthAccountRepository oAuthAccountRepository,
                       PasswordEncoder passwordEncoder,
                       JwtTokenProvider tokenProvider,
                       UserSubscriptionService userSubscriptionService,
                       AccountDeletionStore deletions) {
        this.userRepository = userRepository;
        this.userSubscriptionRepository = userSubscriptionRepository;
        this.refreshTokenRepository = refreshTokenRepository;
        this.oAuthAccountRepository = oAuthAccountRepository;
        this.passwordEncoder = passwordEncoder;
        this.tokenProvider = tokenProvider;
        this.userSubscriptionService = userSubscriptionService;
        this.deletions = deletions;
    }

    /**
     * Result containing both access and refresh tokens
     */
    public static class TokenPair {
        private final String accessToken;
        private final String refreshToken;
        private final User user;
        private final String profileImageUrl; // optional, used for OAuth logins
        private final boolean mfaVerified; // whether MFA was verified

        public TokenPair(String accessToken, String refreshToken, User user) {
            this(accessToken, refreshToken, user, null, false);
        }

        public TokenPair(String accessToken, String refreshToken, User user, String profileImageUrl) {
            this(accessToken, refreshToken, user, profileImageUrl, false);
        }

        public TokenPair(String accessToken, String refreshToken, User user, String profileImageUrl, boolean mfaVerified) {
            this.accessToken = accessToken;
            this.refreshToken = refreshToken;
            this.user = user;
            this.profileImageUrl = profileImageUrl;
            this.mfaVerified = mfaVerified;
        }

        public String getAccessToken() { return accessToken; }
        public String getRefreshToken() { return refreshToken; }
        public User getUser() { return user; }
        public String getProfileImageUrl() { return profileImageUrl; }
        public boolean isMfaVerified() { return mfaVerified; }
    }

    /**
     * Result for login when MFA is required.
     * Contains either full tokens (if MFA not enabled) or temp token (if MFA required).
     */
    public static class LoginResult {
        private final boolean mfaRequired;
        private final String tempToken; // Short-lived token for MFA verification
        private final TokenPair tokenPair; // Full tokens if MFA not required
        private final User user;

        private LoginResult(boolean mfaRequired, String tempToken, TokenPair tokenPair, User user) {
            this.mfaRequired = mfaRequired;
            this.tempToken = tempToken;
            this.tokenPair = tokenPair;
            this.user = user;
        }

        public static LoginResult mfaRequired(String tempToken, User user) {
            return new LoginResult(true, tempToken, null, user);
        }

        public static LoginResult success(TokenPair tokenPair) {
            return new LoginResult(false, null, tokenPair, tokenPair.getUser());
        }

        public boolean isMfaRequired() { return mfaRequired; }
        public String getTempToken() { return tempToken; }
        public TokenPair getTokenPair() { return tokenPair; }
        public User getUser() { return user; }
    }

    @Transactional
    public TokenPair register(RegisterRequest request, String deviceInfo) {
        // Check if username already exists
        if (userRepository.existsByUsername(request.getUsername())) {
            throw new UserAlreadyExistsException("Username is already taken");
        }

        // Check if email already exists
        if (userRepository.existsByEmail(request.getEmail())) {
            throw new UserAlreadyExistsException("Email is already in use");
        }

        // Create new user
        User user = new User();
        user.setUsername(request.getUsername());
        user.setEmail(request.getEmail());
        PasswordRules.requireAcceptable(request.getPassword());
        user.setPasswordHash(passwordEncoder.encode(request.getPassword()));

        User savedUser = userRepository.save(user);

        // Assign default free subscriptions for all available services
        userSubscriptionService.assignDefaultSubscriptions(savedUser);

        // Fetch subscriptions for JWT token generation
        List<UserSubscription> subscriptions = userSubscriptionRepository.findByUser_UserId(savedUser.getUserId());
        savedUser.setSubscriptions(subscriptions);

        // Generate tokens
        return createTokenPair(savedUser, deviceInfo);
    }

    @Transactional
    public LoginResult loginWithMfa(LoginRequest request, String deviceInfo) {
        String identifier = request.getIdentifier().trim();
        String accountKey = identifier.toLowerCase(java.util.Locale.ROOT);

        // Per account, not per address: guessing spread over many addresses is still slowed (audit H4)
        if (failedLogins.isBlocked(accountKey)) {
            throw new TooManyAttemptsException("Too many failed sign-ins for this account. Try again in 15 minutes.");
        }

        Optional<User> found = identifier.contains("@")
                ? userRepository.findByEmailIgnoreCase(identifier)
                : userRepository.findByUsername(identifier);
        User user = found.orElse(null);
        String hash = user == null ? null : user.getPasswordHash();

        // One answer, and one bcrypt check, whether or not the account exists or has a password,
        // so neither the message nor the timing tells an outsider who is registered (audit M6)
        boolean ok = passwordEncoder.matches(PasswordRules.forCheck(request.getPassword()),
                hash == null || hash.isEmpty() ? timingEqualiserHash() : hash);
        if (!ok || hash == null || hash.isEmpty()) {
            failedLogins.tryAcquire(accountKey);
            throw new InvalidCredentialsException(INVALID_LOGIN);
        }
        failedLogins.reset(accountKey);

        // Check if MFA is enabled
        if (Boolean.TRUE.equals(user.getMfaEnabled())) {
            // Generate temporary token for MFA verification
            String tempToken = tokenProvider.generateMfaTempToken(user);
            return LoginResult.mfaRequired(tempToken, user);
        }

        deletions.requireOpen(user.getUserId());

        // No MFA - generate full tokens
        // Ensure default subscriptions exist for existing users (assigns missing ones)
        List<UserSubscription> subscriptions = userSubscriptionService.ensureDefaultSubscriptions(user);
        user.setSubscriptions(subscriptions);

        // Generate tokens (MFA not verified since user doesn't have MFA enabled)
        TokenPair tokenPair = createTokenPair(user, deviceInfo, false);
        return LoginResult.success(tokenPair);
    }

    @Transactional
    public TokenPair login(LoginRequest request, String deviceInfo) {
        // Backward compatible login - throws if MFA is required
        LoginResult result = loginWithMfa(request, deviceInfo);
        if (result.isMfaRequired()) {
            // For backward compatibility, we need to handle this
            // The caller should use loginWithMfa instead
            throw new InvalidCredentialsException("MFA_REQUIRED");
        }
        return result.getTokenPair();
    }

    /**
     * Complete login after MFA verification.
     * Called from MfaController after successful OTP verification.
     */
    @Transactional
    public TokenPair completeMfaLogin(User user, String deviceInfo) {
        deletions.requireOpen(user.getUserId());

        // Ensure default subscriptions exist
        List<UserSubscription> subscriptions = userSubscriptionService.ensureDefaultSubscriptions(user);
        user.setSubscriptions(subscriptions);

        // Generate tokens with MFA verified
        return createTokenPair(user, deviceInfo, true);
    }

    @Transactional
    public TokenPair refreshTokens(String refreshTokenValue, String deviceInfo) {
        // Hash the incoming refresh token to compare with stored hash
        String tokenHash = tokenProvider.hashRefreshToken(refreshTokenValue);

        // Find the valid refresh token
        RefreshToken storedToken = refreshTokenRepository
                .findValidByTokenHash(tokenHash, LocalDateTime.now())
                .orElseThrow(() -> new InvalidCredentialsException("Invalid or expired refresh token"));

        // Get the user
        User user = userRepository.findById(UUID.fromString(storedToken.getUserId()))
                .orElseThrow(() -> new UserNotFoundException("User not found"));
        if (deletions.isClosing(user.getUserId())) {
            throw new InvalidCredentialsException("Invalid or expired refresh token");
        }

        // Ensure default subscriptions exist for users (assigns missing ones)
        List<UserSubscription> subscriptions = userSubscriptionService.ensureDefaultSubscriptions(user);
        user.setSubscriptions(subscriptions);

        // Revoke the old refresh token (rotate)
        storedToken.setRevokedAt(LocalDateTime.now());
        refreshTokenRepository.save(storedToken);

        // Generate new token pair
        return createTokenPair(user, deviceInfo);
    }

    @Transactional
    public void logout(String refreshTokenValue) {
        if (refreshTokenValue != null && !refreshTokenValue.isEmpty()) {
            String tokenHash = tokenProvider.hashRefreshToken(refreshTokenValue);
            refreshTokenRepository.revokeByTokenHash(tokenHash, LocalDateTime.now());
        }
    }

    @Transactional
    public void logoutAll(UUID userId) {
        refreshTokenRepository.revokeAllByUserId(userId.toString(), LocalDateTime.now());
    }

    @Transactional
    public UserInfoResponse getCurrentUser(UUID userId) {
        User user = userRepository.findById(userId)
                .orElseThrow(() -> new UserNotFoundException("User not found"));

        // Ensure default subscriptions exist for users (assigns missing ones)
        List<UserSubscription> subscriptions = userSubscriptionService.ensureDefaultSubscriptions(user);

        Map<String, UserInfoResponse.ServiceInfo> services = new HashMap<>();
        for (UserSubscription subscription : subscriptions) {
            UserInfoResponse.ServiceInfo serviceInfo = new UserInfoResponse.ServiceInfo(
                    subscription.getPlan(),
                    subscription.getStatus(),
                    subscription.getEndDate()
            );
            services.put(subscription.getServiceCode(), serviceInfo);
        }

        // Try to fetch profile image URL from OAuth accounts (prefer Google)
        String profileImageUrl = null;
        List<String> authProviders = new java.util.ArrayList<>();

        try {
            Optional<com.eternivity.auth.entity.OAuthAccount> oauthOpt =
                    oAuthAccountRepository.findByUserAndProvider(user, "google");

            if (oauthOpt.isPresent()) {
                profileImageUrl = oauthOpt.get().getProfileImageUrl();
                authProviders.add("GOOGLE");
            }
        } catch (Exception e) {
            // ignore and continue without profile image
        }

        // Check if user has a local password set
        boolean hasPassword = user.getPasswordHash() != null && !user.getPasswordHash().isEmpty();
        if (hasPassword) {
            authProviders.add(0, "LOCAL"); // Add LOCAL first if present
        }

        // Check MFA status
        boolean mfaEnabled = Boolean.TRUE.equals(user.getMfaEnabled());

        return new UserInfoResponse(
                user.getUserId(),
                user.getUsername(),
                user.getEmail(),
                services,
                profileImageUrl,
                hasPassword,
                authProviders,
                mfaEnabled
        );
    }

    /**
     * Set password for a user who doesn't have one (Google-only users).
     * This allows Google users to enable local login.
     *
     * @param userId The user's ID
     * @param newPassword The new password to set
     * @throws InvalidCredentialsException if user already has a password set or password is too short
     */
    @Transactional
    public void setPassword(UUID userId, String newPassword) {
        // Validate password length
        if (newPassword == null || newPassword.length() < 8) {
            throw new InvalidCredentialsException("Password must be at least 8 characters long");
        }

        User user = userRepository.findById(userId)
                .orElseThrow(() -> new UserNotFoundException("User not found"));

        // Only allow setting password if no password exists
        if (user.getPasswordHash() != null && !user.getPasswordHash().isEmpty()) {
            throw new InvalidCredentialsException("Password already set. Use change password instead.");
        }

        PasswordRules.requireAcceptable(newPassword);
        user.setPasswordHash(passwordEncoder.encode(newPassword));
        userRepository.save(user);

        // No need to revoke tokens - user is just enabling local login
    }

    @Transactional
    public void changePassword(UUID userId, String oldPassword, String newPassword) {
        // Validate password length
        if (newPassword == null || newPassword.length() < 8) {
            throw new InvalidCredentialsException("Password must be at least 8 characters long");
        }

        User user = userRepository.findById(userId)
                .orElseThrow(() -> new UserNotFoundException("User not found"));

        // Check if user has a password to change
        if (user.getPasswordHash() == null || user.getPasswordHash().isEmpty()) {
            throw new InvalidCredentialsException("No password set. Use set password instead.");
        }

        if (!passwordEncoder.matches(PasswordRules.forCheck(oldPassword), user.getPasswordHash())) {
            throw new InvalidCredentialsException("Old password is incorrect");
        }

        // Check if new password is same as old password
        if (passwordEncoder.matches(PasswordRules.forCheck(newPassword), user.getPasswordHash())) {
            throw new InvalidCredentialsException("New password must be different from your current password");
        }

        PasswordRules.requireAcceptable(newPassword);
        user.setPasswordHash(passwordEncoder.encode(newPassword));
        userRepository.save(user);

        // Revoke all refresh tokens on password change for security
        refreshTokenRepository.revokeAllByUserId(userId.toString(), LocalDateTime.now());
    }

    /**
     * Create a new token pair (access + refresh) and store refresh token hash in DB
     */
    private TokenPair createTokenPair(User user, String deviceInfo) {
        return createTokenPair(user, deviceInfo, false);
    }

    /**
     * Create a new token pair (access + refresh) and store refresh token hash in DB
     * @param mfaVerified Whether MFA was verified during this login
     */
    private TokenPair createTokenPair(User user, String deviceInfo, boolean mfaVerified) {
        // Generate access token with MFA status
        String accessToken = tokenProvider.generateAccessToken(user, mfaVerified);

        // Generate refresh token
        String refreshToken = tokenProvider.generateRefreshToken();
        String refreshTokenHash = tokenProvider.hashRefreshToken(refreshToken);

        // Store refresh token in DB
        RefreshToken refreshTokenEntity = new RefreshToken();
        refreshTokenEntity.setUserId(user.getUserId().toString());
        refreshTokenEntity.setTokenHash(refreshTokenHash);
        refreshTokenEntity.setExpiresAt(LocalDateTime.now().plusSeconds(
                tokenProvider.getRefreshTokenExpirationMillis() / 1000));
        refreshTokenEntity.setCreatedAt(LocalDateTime.now());
        refreshTokenEntity.setLastUsedAt(LocalDateTime.now());
        refreshTokenEntity.setDeviceInfo(deviceInfo != null ?
                deviceInfo.substring(0, Math.min(deviceInfo.length(), 100)) : null);

        refreshTokenRepository.save(refreshTokenEntity);

        // For non-OAuth flows we don't have a profile image URL
        return new TokenPair(accessToken, refreshToken, user, null, mfaVerified);
    }

    /**
     * @deprecated Use register(RegisterRequest, String) instead
     */
    @Deprecated
    @Transactional
    public AuthResponse register(RegisterRequest request) {
        TokenPair tokenPair = register(request, null);
        return new AuthResponse(tokenPair.getAccessToken(),
                tokenPair.getUser().getUsername(),
                tokenPair.getUser().getEmail());
    }

    /**
     * @deprecated Use login(LoginRequest, String) instead
     */
    @Deprecated
    @Transactional(readOnly = true)
    public AuthResponse login(LoginRequest request) {
        TokenPair tokenPair = login(request, null);
        return new AuthResponse(tokenPair.getAccessToken(),
                tokenPair.getUser().getUsername(),
                tokenPair.getUser().getEmail());
    }
}

const passport       = require('passport');
const GitHubStrategy = require('passport-github2').Strategy;
const GoogleStrategy = require('passport-google-oauth20').Strategy;
const UserModel      = require('../models/userModel');
require('dotenv').config();

// ── GitHub OAuth ───────────────────────────────────────────────────────────
if (process.env.GITHUB_CLIENT_ID && process.env.GITHUB_CLIENT_SECRET) {

    passport.use(new GitHubStrategy(
        {
            clientID:     process.env.GITHUB_CLIENT_ID,
            clientSecret: process.env.GITHUB_CLIENT_SECRET,
            callbackURL:  process.env.GITHUB_CALLBACK_URL,
            scope:        ['user:email'],
        },
        async (accessToken, refreshToken, profile, done) => {
            try {

                let user = await UserModel.findByOAuth('github', profile.id);
                if (user) return done(null, user);

                const email = profile.emails?.[0]?.value || `${profile.id}@github.noemail`;

                user = await UserModel.findByEmail(email);

                if (user) {
                    return done(null, user);
                }

                const username = `gh_${profile.username || profile.id}`;

                user = await UserModel.create({
                    username: username.slice(0, 50),
                    email,
                    passwordHash: null,
                    oauthProvider: 'github',
                    oauthId: profile.id,
                });

                done(null, user);

            } catch (err) {
                done(err, null);
            }
        }
    ));
}

// ── Google OAuth ───────────────────────────────────────────────────────────
if (process.env.GOOGLE_CLIENT_ID && process.env.GOOGLE_CLIENT_SECRET) {

    passport.use(new GoogleStrategy(
        {
            clientID:     process.env.GOOGLE_CLIENT_ID,
            clientSecret: process.env.GOOGLE_CLIENT_SECRET,
            callbackURL:  process.env.GOOGLE_CALLBACK_URL,
        },
        async (accessToken, refreshToken, profile, done) => {
            try {

                let user = await UserModel.findByOAuth('google', profile.id);
                if (user) return done(null, user);

                const email = profile.emails?.[0]?.value;

                if (!email) {
                    return done(new Error('No email from Google'), null);
                }

                user = await UserModel.findByEmail(email);

                if (user) {
                    return done(null, user);
                }

                const username =
                    `g_${(profile.displayName || profile.id)
                        .replace(/\s+/g, '_')
                        .slice(0, 47)}`;

                user = await UserModel.create({
                    username,
                    email,
                    passwordHash: null,
                    oauthProvider: 'google',
                    oauthId: profile.id,
                });

                done(null, user);

            } catch (err) {
                done(err, null);
            }
        }
    ));
}

// ── Passport Session Stubs ────────────────────────────────────────────────
passport.serializeUser((user, done) => done(null, user.id));

passport.deserializeUser(async (id, done) => {
    try {
        const user = await UserModel.findById(id);
        done(null, user);
    } catch (err) {
        done(err, null);
    }
});

module.exports = passport;
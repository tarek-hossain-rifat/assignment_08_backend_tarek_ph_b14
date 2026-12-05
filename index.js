import "dotenv/config";

import express from "express";
import cors from "cors";
import cookieParser from "cookie-parser";
import { MongoClient, ObjectId } from "mongodb";
import bcrypt from "bcryptjs";
import { SignJWT, jwtVerify } from "jose";

const app = express();
const port = process.env.PORT || 8000;

const JWT_SECRET = new TextEncoder().encode(process.env.JWT_SECRET);

if (!process.env.JWT_SECRET || process.env.JWT_SECRET.length < 32) {
  throw new Error("JWT_SECRET must be at least 32 characters long.");
}

// ===============================
// CORS
// ===============================

const allowedOrigins = ["http://localhost:3000", process.env.CLIENT_URL].filter(
  Boolean,
);

app.use(
  cors({
    origin: allowedOrigins,
    credentials: true,
    methods: ["GET", "POST", "PUT", "PATCH", "DELETE"],
    allowedHeaders: ["Content-Type", "Authorization"],
  }),
);

app.use(express.json());
app.use(cookieParser());

// ===============================
// MongoDB
// ===============================

const client = new MongoClient(process.env.MONGODB_URI);

await client.connect();

console.log("MongoDB connected successfully!");

const db = client.db("assignment-08-ph-tarek-db");
const usersCollections = db.collection("user");

// ===============================
// Cookie Configuration
// ===============================

const cookieOptions = {
  httpOnly: true,
  secure: process.env.NODE_ENV === "production",
  sameSite: "lax",
  maxAge: 7 * 24 * 60 * 60 * 1000,
  path: "/",
};

// ===============================
// Home
// ===============================

app.get("/", (req, res) => {
  res.send("Evently Backend is running!");
});

// ===============================
// Signup
// ===============================

app.post("/api/signupnewuser", async (req, res) => {
  try {
    const { name, email, password } = req.body;

    if (!name?.trim() || !email?.trim() || !password) {
      return res.status(400).json({
        success: false,
        message: "All fields are required.",
      });
    }

    const normalizedEmail = email.trim().toLowerCase();

    const existingUser = await usersCollections.findOne({
      email: normalizedEmail,
    });

    if (existingUser) {
      return res.status(409).json({
        success: false,
        message: "Email already exists.",
      });
    }

    const hashedPassword = await bcrypt.hash(password, 12);

    const newUser = {
      name: name.trim(),
      email: normalizedEmail,
      password: hashedPassword,
      image: null,
      createdAt: new Date(),
    };

    const result = await usersCollections.insertOne(newUser);

    return res.status(201).json({
      success: true,
      message: "Account created successfully!",
      userId: result.insertedId.toString(),
    });
  } catch (error) {
    console.error("Signup error:", error);

    return res.status(500).json({
      success: false,
      message: "Signup failed. Please try again.",
    });
  }
});

// ===============================
// Sign In
// ===============================

app.post("/api/signinuser", async (req, res) => {
  try {
    const { email, password } = req.body;

    if (!email?.trim() || !password) {
      return res.status(400).json({
        success: false,
        message: "Email and password are required.",
      });
    }

    const normalizedEmail = email.trim().toLowerCase();

    const user = await usersCollections.findOne({
      email: normalizedEmail,
    });

    if (!user) {
      return res.status(401).json({
        success: false,
        message: "Invalid email or password.",
      });
    }

    const isPasswordMatched = await bcrypt.compare(password, user.password);

    if (!isPasswordMatched) {
      return res.status(401).json({
        success: false,
        message: "Invalid email or password.",
      });
    }

    const token = await new SignJWT({
      userId: user._id.toString(),
      email: user.email,
    })
      .setProtectedHeader({ alg: "HS256" })
      .setIssuedAt()
      .setExpirationTime("7d")
      .sign(JWT_SECRET);

    res.cookie("token", token, cookieOptions);

    return res.status(200).json({
      success: true,
      message: "Sign in successful!",
      user: {
        id: user._id.toString(),
        name: user.name,
        email: user.email,
        image: user.image || null,
      },
    });
  } catch (error) {
    console.error("Signin error:", error);

    return res.status(500).json({
      success: false,
      message: "Something went wrong during sign in.",
    });
  }
});

// ===============================
// Get Current User
// ===============================

app.get("/api/auth/me", async (req, res) => {
  try {
    const token = req.cookies.token;

    if (!token) {
      return res.status(401).json({
        success: false,
        message: "Please sign in.",
      });
    }

    const { payload } = await jwtVerify(token, JWT_SECRET);

    if (
      typeof payload.userId !== "string" ||
      !ObjectId.isValid(payload.userId)
    ) {
      return res.status(401).json({
        success: false,
        message: "Invalid user token.",
      });
    }

    const user = await usersCollections.findOne(
      { _id: new ObjectId(payload.userId) },
      { projection: { password: 0 } },
    );

    if (!user) {
      return res.status(404).json({
        success: false,
        message: "User not found.",
      });
    }

    return res.status(200).json({
      success: true,
      user: {
        id: user._id.toString(),
        name: user.name,
        email: user.email,
        image: user.image || null,
      },
    });
  } catch (error) {
    console.error("Get current user error:", error);

    return res.status(401).json({
      success: false,
      message: "Invalid or expired session.",
    });
  }
});

// ===============================
// Sign Out
// ===============================

app.post("/api/auth/signout", (req, res) => {
  res.clearCookie("token", {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "lax",
    path: "/",
  });

  return res.status(200).json({
    success: true,
    message: "Signed out successfully!",
  });
});

// ===============================
// Get All Users
// ===============================

app.get("/allusers", async (req, res) => {
  try {
    const users = await usersCollections
      .find({}, { projection: { password: 0 } })
      .toArray();

    return res.status(200).json(users);
  } catch (error) {
    console.error("Get users error:", error);

    return res.status(500).json({
      success: false,
      message: "Failed to fetch users.",
    });
  }
});

// ===============================
// Start Server
// ===============================

app.listen(port, () => {
  console.log(`Server is running on port ${port}`);
});

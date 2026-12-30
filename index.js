const express = require("express");
const cors = require("cors");
const { MongoClient, ServerApiVersion, ObjectId } = require("mongodb");
require("dotenv").config();
const jwt = require("jsonwebtoken");
const cookieParser = require("cookie-parser");
const { OAuth2Client } = require("google-auth-library");
const { randomBytes, scrypt, timingSafeEqual } = require("crypto");
const { promisify } = require("util");
const scryptAsync = promisify(scrypt);
const app = express();
const port = process.env.PORT || 5000;
const googleClient = new OAuth2Client();

const cookieOptions = {
  httpOnly: true,
  secure: process.env.NODE_ENV === "production",
  sameSite: process.env.NODE_ENV === "production" ? "none" : "strict",
};

// middleware
app.use(
  cors({
    origin: [
      "http://localhost:5173",
      "http://localhost:5174",
      "https://work-nest-client-three.vercel.app",
      ...(process.env.CLIENT_ORIGIN ? [process.env.CLIENT_ORIGIN] : []),
    ],
    credentials: true,
    optionsSuccessStatus: 200,
  })
);

app.use(express.json());
// app.use(cors(corsOptions));
app.use(cookieParser());

// verify jwt middleware
const verifyToken = (req, res, next) => {
  const token = req.cookies?.token;
  if (!token) return res.status(401).send({ message: "unauthorized access" });
  jwt.verify(token, process.env.ACCESS_TOKEN, (err, decoded) => {
    if (err) return res.status(401).send({ message: "unauthorized access" });
    req.user = decoded;
    next();
  });
};

const hashPassword = async (password) => {
  const salt = randomBytes(16).toString("hex");
  const hash = await scryptAsync(password, salt, 64);
  return { salt, hash: hash.toString("hex") };
};

const verifyPassword = async (password, salt, storedHash) => {
  const hash = await scryptAsync(password, salt, 64);
  const stored = Buffer.from(storedHash, "hex");
  return stored.length === hash.length && timingSafeEqual(stored, hash);
};

const publicUser = ({ email, name, photoURL }) => ({
  email,
  displayName: name || email,
  photoURL: photoURL || "",
});

const createSession = (res, user) => {
  const token = jwt.sign(
    {
      email: user.email,
      name: user.displayName,
      photoURL: user.photoURL,
    },
    process.env.ACCESS_TOKEN,
    { expiresIn: "1d" }
  );
  res.cookie("token", token, cookieOptions).send({ success: true, user });
};

const uri = `mongodb+srv://${process.env.DB_USER}:${process.env.DB_PASS}@cluster0.nbrjeuw.mongodb.net/?retryWrites=true&w=majority&appName=Cluster0`;


// Create a MongoClient with a MongoClientOptions object to set the Stable API version
const client = new MongoClient(uri, {
  serverApi: {
    version: ServerApiVersion.v1,
    strict: true,
    deprecationErrors: true,
  },
});

async function run() {
  try {
    // Connect the client to the server	(optional starting in v4.7)
    // await client.connect();
    // Send a ping to confirm a successful connection

    const jobsCollection = client.db("jobNestDB").collection("jobs");
    const bidsCollection = client.db("jobNestDB").collection("bids");
    const usersCollection = client.db("jobNestDB").collection("users");

    app.post("/auth/register", async (req, res) => {
      const { email, password, name, photoURL } = req.body || {};
      const normalizedEmail =
        typeof email === "string" ? email.trim().toLowerCase() : "";
      if (
        !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(normalizedEmail) ||
        typeof password !== "string" ||
        password.length < 8 ||
        password.length > 128 ||
        typeof name !== "string" ||
        !name.trim()
      ) {
        return res.status(400).send({ message: "Invalid registration details." });
      }

      try {
        await usersCollection.createIndex({ email: 1 }, { unique: true });
        const credentials = await hashPassword(password);
        const userRecord = {
          email: normalizedEmail,
          name: name.trim(),
          photoURL: typeof photoURL === "string" ? photoURL.trim() : "",
          passwordSalt: credentials.salt,
          passwordHash: credentials.hash,
          createdAt: new Date(),
        };
        await usersCollection.insertOne(userRecord);
        createSession(res, publicUser(userRecord));
      } catch (error) {
        if (error.code === 11000) {
          return res.status(409).send({ message: "An account with this email already exists." });
        }
        console.error("Registration failed:", error);
        res.status(500).send({ message: "Unable to create account." });
      }
    });

    app.post("/auth/login", async (req, res) => {
      const body = req.body || {};
      const email =
        typeof body.email === "string"
          ? body.email.trim().toLowerCase()
          : "";
      const password = body.password;
      if (!email || typeof password !== "string") {
        return res.status(400).send({ message: "Email and password are required." });
      }

      try {
        const userRecord = await usersCollection.findOne({ email });
        const valid =
          userRecord?.passwordSalt &&
          userRecord?.passwordHash &&
          (await verifyPassword(
            password,
            userRecord.passwordSalt,
            userRecord.passwordHash
          ));
        if (!valid) {
          return res.status(401).send({ message: "Invalid email or password." });
        }
        createSession(res, publicUser(userRecord));
      } catch (error) {
        console.error("Login failed:", error);
        res.status(500).send({ message: "Unable to sign in." });
      }
    });

    app.post("/auth/google", async (req, res) => {
      const body = req.body || {};
      const googleClientId =
        process.env.GOOGLE_CLIENT_ID || process.env.VITE_GOOGLE_CLIENT_ID;
      if (!googleClientId) {
        return res.status(503).send({ message: "Google sign-in is not configured." });
      }
      if (typeof body.credential !== "string") {
        return res.status(400).send({ message: "Google credential is required." });
      }

      try {
        const ticket = await googleClient.verifyIdToken({
          idToken: body.credential,
          audience: googleClientId,
        });
        const payload = ticket.getPayload();
        if (!payload?.email || !payload.email_verified) {
          return res.status(401).send({ message: "Google account could not be verified." });
        }
        createSession(
          res,
          publicUser({
            email: payload.email.toLowerCase(),
            name: payload.name,
            photoURL: payload.picture,
          })
        );
      } catch (error) {
        console.error("Google sign-in failed:", error);
        res.status(401).send({ message: "Google sign-in could not be verified." });
      }
    });

    app.get("/auth/me", verifyToken, (req, res) => {
      res.send({
        user: publicUser({
          email: req.user.email,
          name: req.user.name,
          photoURL: req.user.photoURL,
        }),
      });
    });

    // Clear token on logout
    const clearSession = (req, res) => {
      res.clearCookie("token", cookieOptions).send({ success: true });
    };
    app.get("/logout", clearSession);
    app.post("/logout", clearSession);

    // get all jobs
    app.get("/jobs", async (req, res) => {
      const result = await jobsCollection.find().toArray();

      res.send(result);
    });

    // get single job
    app.get("/job/:id", async (req, res) => {
      const id = req.params.id;
      const query = { _id: new ObjectId(id) };
      const result = await jobsCollection.findOne(query);
      res.send(result);
    });

    // save apply job data
    app.post("/bid", async (req, res) => {
      const bidData = req.body;

      // check if its a duplicate request
      const query = {
        email: bidData.email,
        jobId: bidData.jobId,
      };
      const alreadyApplied = await bidsCollection.findOne(query);
      console.log(alreadyApplied);
      if (alreadyApplied) {
        return res
          .status(400)
          .send("You have already placed a request on this job.");
      }

      const result = await bidsCollection.insertOne(bidData);

      // update bid count in jobs collection
      const updateDoc = {
        $inc: { bid_count: 1 },
      };
      const jobQuery = { _id: new ObjectId(bidData.jobId) };
      const updateBidCount = await jobsCollection.updateOne(
        jobQuery,
        updateDoc
      );
      console.log(updateBidCount);
      res.send(result);
    });

    // set new added job data
    app.post("/job", async (req, res) => {
      const jobData = req.body;
      const result = await jobsCollection.insertOne(jobData);
      res.send(result);
    });

    // get all jobs posted by a specific user
    app.get("/jobs/:email",  async (req, res) => {
      // const tokenEmail = req.user.email;
      const email = req.params.email;
      // if (tokenEmail !== email) {
      //   return res.status(403).send({ message: "forbidden access" });
      // }
      const query = { "buyer.email": email };
      const result = await jobsCollection.find(query).toArray();
      res.send(result);
    });

    // delete a job data from db
    app.delete("/job/:id", async (req, res) => {
      const id = req.params.id;
      const query = { _id: new ObjectId(id) };
      const result = await jobsCollection.deleteOne(query);
      res.send(result);
    });

    // update a job in db
    app.put("/job/:id", async (req, res) => {
      const id = req.params.id;
      const jobData = req.body;
      const query = { _id: new ObjectId(id) };
      const options = { upsert: true };
      const updateDoc = {
        $set: {
          ...jobData,
        },
      };
      const result = await jobsCollection.updateOne(query, updateDoc, options);
      res.send(result);
    });

    // get all bids for a user by email from db
    app.get("/my-bids/:email",  async (req, res) => {
      const email = req.params.email;
      const query = { email };
      const result = await bidsCollection.find(query).toArray();
      res.send(result);
    });

    //Get all bid requests from db for job owner
    app.get("/bid-requests/:email",  async (req, res) => {
      const email = req.params.email;
      const query = { "buyer.email": email };
      const result = await bidsCollection.find(query).toArray();
      res.send(result);
    });

    // Update Bid status
    app.patch("/bid/:id", async (req, res) => {
      const id = req.params.id;
      const status = req.body;
      const query = { _id: new ObjectId(id) };
      const updateDoc = {
        $set: status,
      };
      const result = await bidsCollection.updateOne(query, updateDoc);
      res.send(result);
    });

    // Get all jobs data from db for pagination
    app.get("/all-jobs", async (req, res) => {
      const size = parseInt(req.query.size);
      const page = parseInt(req.query.page) - 1;
      const filter = req.query.filter;
      const sort = req.query.sort;
      const search = req.query.search;
      console.log(size, page);

      let query = {
        job_title: { $regex: search, $options: "i" },
      };
      if (filter) query.category = filter;
      let options = {};
      if (sort) options = { sort: { deadline: sort === "asc" ? 1 : -1 } };
      const result = await jobsCollection
        .find(query, options)
        .skip(page * size)
        .limit(size)
        .toArray();

      res.send(result);
    });

    // Get all jobs data count from db
    app.get("/jobs-count", async (req, res) => {
      const filter = req.query.filter;
      const search = req.query.search;
      let query = {
        job_title: { $regex: search, $options: "i" },
      };
      if (filter) query.category = filter;
      const count = await jobsCollection.countDocuments(query);

      res.send({ count });
    });

    // await client.db("admin").command({ ping: 1 });
    console.log(
      "Pinged your deployment. You successfully connected to MongoDB!"
    );
  } finally {
    // Ensures that the client will close when you finish/error
    // await client.close();
  }
}
run().catch((error) => {
  console.error("Server initialization failed:", error);
});

app.get("/", (req, res) => {
  res.send("Work nest server is running");
});

if (require.main === module) {
  app.listen(port, () => {
    console.log(`work nest server is running on port ${port}`);
  });
}

module.exports = app;

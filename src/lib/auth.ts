import { betterAuth } from "better-auth";
import { MongoClient } from "mongodb";
import { mongodbAdapter } from "@better-auth/mongo-adapter";
import { jwt } from "better-auth/plugins";

function createAuth(client: MongoClient) {
  const db = client.db("trimly");

  return betterAuth({
    database: mongodbAdapter(db, {
      client,
    }),
    user: {
      additionalFields: {
        role: {
          type: ["admin", "user", "staff"],
          input: true,
          defaultValue: "user",
        },
      },
    },
    databaseHooks: {
      user: {
        create: {
          before: async (user) => {
            const safeRole = user.role === "staff" ? "staff" : "user";
            return {
              data: {
                ...user,
                role: safeRole,
              },
            };
          },
        },
      },
    },
    emailAndPassword: {
      enabled: true,
      autoSignIn: false,
    },
    socialProviders: {
      google: {
        clientId: process.env.GOOGLE_CLIENT_ID as string,
        clientSecret: process.env.GOOGLE_CLIENT_SECRET as string,
      },
    },
    plugins: [jwt()],
    session: {
      cookieCache: {
        enabled: true,
        strategy: "jwt",
        maxAge: 7 * 24 * 60 * 60,
      },
    },
  });
}

const globalForAuth = globalThis as typeof globalThis & {
  __trimlyAuthPromise?: Promise<ReturnType<typeof createAuth>>;
};

export function getAuth() {
  globalForAuth.__trimlyAuthPromise ??= (async () => {
    const client = new MongoClient(process.env.MONGODB_URI as string, {
      maxPoolSize: 10,
      serverSelectionTimeoutMS: 5000,
    });

    try {
      // The first connect must succeed. If it fails, throw the client
      // away so the next request retries with a fresh one, instead of
      // reusing a dead client ("Topology is closed") forever.
      await client.connect();
      return createAuth(client);
    } catch (err) {
      globalForAuth.__trimlyAuthPromise = undefined;
      await client.close().catch(() => {});
      throw err;
    }
  })();

  return globalForAuth.__trimlyAuthPromise;
}

export type Auth = Awaited<ReturnType<typeof getAuth>>;

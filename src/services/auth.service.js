import logger from '#config/logger';
import bcrypt from 'bcrypt';
import { db } from '#config/database';
import { users } from '#models/user.model';
import { eq } from 'drizzle-orm';

export const hashPassword = async (password) => {
  try {
    return bcrypt.hash(password, 10);
  } catch (error) {
    logger.error(`Error hashing the password: ${error}`);
    // eslint-disable-next-line preserve-caught-error
    throw new Error('Error hashing');
  }
};

export const comparePassword = async (password, hashedPassword) => {
  try {
    return await bcrypt.compare(password, hashedPassword);
  } catch (error) {
    logger.error(`Error comparing the password: ${error}`);
    // eslint-disable-next-line preserve-caught-error
    throw new Error('Error comparing passwords');
  }
};

export const authenticateUser = async (emailOrData, passwordArg) => {
  const email = typeof emailOrData === 'object' && emailOrData !== null ? emailOrData.email : emailOrData;
  const password = typeof emailOrData === 'object' && emailOrData !== null ? emailOrData.password : passwordArg;

  try {
    const [user] = await db.select().from(users).where(eq(users.email, email)).limit(1);

    if (!user) {
      throw new Error('User not found');
    }

    const isPasswordValid = await comparePassword(password, user.password);

    if (!isPasswordValid) {
      throw new Error('Invalid password');
    }

    return user;
  } catch (error) {
    logger.error(`Error authenticating user: ${error}`);
    throw error;
  }
};

export const createUser = async ({ name, email, password, role = 'user' }) => {
  try {
    const existingUser = db.select().from(users).where(eq(users.email, email)).limit(1);

    if (existingUser) {
      throw new Error('User already exists');
    }

    const password_hash = await hashPassword(password);

    const [newUser] = await db.insert(users).values({ name, email, password: password_hash, role }).returning({ id: users.id, name: users.name, email: users.email, role:users.role, crated_at: users.created_at });

    logger.info(`User ${newUser.email} created successfully`);
    return newUser;
  } catch (error) {
    logger.error(`Error creating the user: ${error}`);
    throw error;
  }
};
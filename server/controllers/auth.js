const { connect } = require('getstream');
const { StreamChat } = require('stream-chat');
const bcrypt = require('bcrypt');
const crypto = require('crypto');
require('dotenv').config();

const api_key = process.env.STREAM_API_KEY;
const api_secret = process.env.STREAM_API_SECRET;
const app_id = process.env.STREAM_APP_ID;

const signup = async (req, res) => {
  try {
    const { fullName, username, password, phoneNumber } = req.body;

    const userId = crypto.randomBytes(16).toString('hex');
    const serverClient = connect(api_key, api_secret, app_id);
    const chatClient = StreamChat.getInstance(api_key, api_secret);

    const hashedPassword = await bcrypt.hash(password, 10);

    // ✅ Create/Update user in Stream Chat
    await chatClient.upsertUser({
      id: userId,
      name: fullName,
      username,
      phoneNumber,
      hashedPassword,
    });

    const token = serverClient.createUserToken(userId);

    res.status(200).json({
      token,
      fullName,
      username,
      userId,
      hashedPassword,
      phoneNumber,
    });
  } catch (error) {
    console.error(error);
    res.status(500).json({ message: error.message || error });
  }
};

const login = async (req, res) => {
  try {
    const { username, password } = req.body;

    const serverClient = connect(api_key, api_secret, app_id);
    const chatClient = StreamChat.getInstance(api_key, api_secret);

    // Find user by username
    const { users } = await chatClient.queryUsers({ username });

    if (!users.length) return res.status(400).json({ message: 'User not found' });

    const user = users[0];
    const success = await bcrypt.compare(password, user.hashedPassword);

    if (!success) return res.status(401).json({ message: 'Incorrect password' });

    const token = serverClient.createUserToken(user.id);

    res.status(200).json({
      token,
      fullName: user.name,
      username,
      userId: user.id,
    });
  } catch (error) {
    console.error(error);
    res.status(500).json({ message: error.message || error });
  }
};

module.exports = { signup, login };

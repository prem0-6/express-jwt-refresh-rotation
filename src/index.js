import dotenv from "dotenv";
import express from "express";
import jwt from "jsonwebtoken";
import bcrypt  from "bcryptjs";
import User from "./models/User.js";
import mongoose from "mongoose"; 
import  { z } from "zod";
import cookieParser from "cookie-parser";
import accesstoken from "./middleware/auth.js";
import connectDB from "./connection.js";

const app = express();
app.use(cookieParser());
app.use(express.json());
dotenv.config();
const registerSchema = z.object({
    email :z.string().email(),
    password :z.string()
    .min(6,"Password must e atleast of 6 characters")
    .regex(/[a-z]/,"Must contain at least 1 lowercase letter")
    .regex(/[A-Z]/,"Must contain at least 1 Uppercase letter")
    .regex(/[0-9]/,"Must contain at least 1 number letter")
    .regex(/[^A-Za-z0-9]/,"Must contain at least 1 Special character")
});
const loginSchema = z.object({
    email : z.string().email(),
    password : z.string().min(6)
});
//Signup
app.post('/register',async(req,res)=>{
    const pareresult = registerSchema.safeParse(req.body);
    if(!pareresult.success){
        return res.json({message:"Missing fields in the password"});
    }
    const{email,password} = pareresult.data;
    const finduser = await User.findOne({email});
    if(finduser){
        return res.json({message:"email already exist!"});
    }
    const hashedpassword = await bcrypt.hash(password,12);
    const newuser = await  new User ({email,password:hashedpassword});
    await newuser.save();
    res.json({message:"Registered Successfull "});
});
//Login
app.post('/login',async(req,res)=>{
    const pareresult = loginSchema.safeParse(req.body);
    if(!pareresult.success){
        return res.json({message:"Missing fields in the password"});
    }
    const{email,password} = pareresult.data;
    if(!email || !password){
        return res.json({message:"Email and Password is required"});
    }
    const finduser = await User.findOne({email});
    if(!finduser){
        return res.json({message:"Invalid Email"});
    }
    const debuggedpassword = await bcrypt.compare(password,finduser.password);
    if(!debuggedpassword){
        return res.json({message:"Wrong Password"});
    }
    const AccessToken = jwt.sign({email},process.env.ACCESS_SECRET,{expiresIn:"15m"});
    const RefreshToken = jwt.sign({email},process.env.REFRESH_SECRET,{expiresIn:"7d"});
    finduser.refreshtoken = RefreshToken;
    await finduser.save();
    res.cookie("refreshtoken",RefreshToken,{
        httpOnly:true,
        secure:true,
        sameSite:"strict",
        maxAge:7 * 24 * 60 * 60 * 1000
    });
    return res.json({accesstoken:AccessToken});
    
});
app.post('/refresh', async (req, res) => {
    try {
        const oldToken = req.cookies.refreshtoken;
        if (!oldToken) {
            return res.status(401).json({ message: "No refresh token" });
        }

        const decoded = jwt.verify(oldToken, process.env.REFRESH_SECRET);

        // 3) Check if this refresh token matches DB
        const user = await User.findOne({ email: decoded.email });
        if (!user) {
            return res.status(401).json({ message: "User not found" });
        }

        if (user.refreshtoken !== oldToken) {
            return res.status(403).json({ message: "Token reuse detected" });
        }

        // 4) Generate new tokens
        const newAccessToken = jwt.sign(
            { email: decoded.email },
            process.env.ACCESS_SECRET,
            { expiresIn: "15m" }
        );

        const newRefreshToken = jwt.sign(
            { email: decoded.email },
            process.env.REFRESH_SECRET,
            { expiresIn: "7d" }
        );

        // 5) Save new refresh token (rotation)
        user.refreshtoken = newRefreshToken;
        await user.save();

        // 6) Send new refresh token as cookie
        res.cookie("refreshtoken", newRefreshToken, {
            httpOnly: true,
            secure: true,
            sameSite: "strict",
            maxAge: 7 * 24 * 60 * 60 * 1000
        });

        // 7) Send new access token
        return res.json({ accesstoken: newAccessToken });

    } catch (err) {
        return res.status(401).json({ message: "Invalid refresh token" });
    }
});
app.get('/info',accesstoken,async(req,res)=>{
    return res.json({
        email : req.user.email,
        password:req.user.password
    });

});
connectDB();
let PORT = 8000;
app.listen(PORT,()=>{
    console.log("Server Started");
});


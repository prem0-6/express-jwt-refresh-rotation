import mongoose from "mongoose";

const connectDB = async()=>{
    try{
        await mongoose.connect(process.env.MONGO_URL);
        console.log("MongoDB connection Succesfull");
    }
    catch(error){
        console.error("Connecting mongodb failed");
    }
}
export default connectDB;
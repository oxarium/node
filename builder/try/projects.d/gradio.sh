echo gradio | put requirements.txt
printf 'import gradio as gr\ndemo = gr.Interface(fn=lambda name: "hi " + name, inputs="text", outputs="text", title="a page of a model")\ndemo.launch()\n' | put app.py
text="a page of a model"
